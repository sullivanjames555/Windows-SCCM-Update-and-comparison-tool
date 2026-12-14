#Requires -Version 5.1
<#
.SYNOPSIS
    UpdateHealthKit analyzer (PowerShell edition). Compares collector bundles with Microsoft's
    latest Windows/.NET releases and with your SCCM site (and optionally WSUS), then writes an
    HTML + JSON report explaining what needs updating and why the device isn't updating.

.DESCRIPTION
    Pure Windows PowerShell 5.1: no compiled code, so it runs anywhere signed scripts are allowed.
    Run it on an admin PC with internet access (Microsoft data is cached so later runs can use
    -Offline). SCCM is queried over WMI/DCOM as the current user.

.PARAMETER InputPath
    REQUIRED. The collector's output, copied to this PC. Any of:
      - the zip:                 C:\Bundles\UpdateHealth_PC123_20261124-101500.zip
      - the unzipped folder:     C:\Bundles\UpdateHealth_PC123_20261124-101500
      - collection.json inside it
      - a folder (or share) holding many zips/folders -> one report per PC plus index.html
      - several of the above, comma-separated
    The collector names its output UpdateHealth_<PCNAME>_<yyyyMMdd-HHmmss> and writes it next to
    Invoke-UpdateHealthCollector.ps1 (or %TEMP%), printing the exact path when it finishes.

.PARAMETER SiteServer
    Your SCCM SMS Provider, usually the primary site server (the server the SCCM console
    connects to). Short name or FQDN, e.g. CM01 or CM01.corp.example.com.
    To find it: SCCM console > Administration > Site Configuration > Servers and Site System
    Roles > the server with the "SMS Provider" role. Or confirm with:
        Get-WmiObject -ComputerName CM01 -Namespace root\SMS -Class SMS_ProviderLocation
    Run as an account that can open the SCCM console (Read-only Analyst is enough); the query
    uses WMI over DCOM like the console. Leave it out to skip the SCCM-side checks.

    With several sites, list one SMS Provider per site (or just the CAS, which sees the whole
    hierarchy): -SiteServer CM01, CM02, CM03. Each PC is compared with the site it reports to
    (its site code from the collector), and the SCCM server health checks cover every site.

.PARAMETER SiteCode
    Three-character site code, e.g. ABC. Only needed if auto-detection from -SiteServer fails
    (only used when one -SiteServer is given).

.PARAMETER SccmConnection
    How to reach the SMS Provider. Auto (default) tries, in order:
      DCOM          like the SCCM console: TCP 135 + dynamic RPC ports
      WinRM         PowerShell remoting / WS-Man: TCP 5985 (use when "RPC server is unavailable")
      AdminService  SCCM REST API https://<SiteServer>/AdminService: TCP 443
    and uses the first that works. Force one with e.g. -SccmConnection WinRM.

.PARAMETER Credential
    Account to query SCCM with, if your logged-on account has no SCCM rights or this PC is not
    domain-joined. Example: -Credential (Get-Credential CORP\sccm-reader)

.PARAMETER SkipCertificateCheck
    AdminService only: accept the site server's HTTPS certificate even if this PC doesn't trust it
    (e.g. the self-signed "enhanced HTTP" certificate). Prefer trusting the certificate instead.

.PARAMETER WsusServer
    Optional WSUS server to look the device up in, usually your software update point (SUP),
    e.g. SUP01. Needs RSAT "Windows Server Update Services Tools" on this PC.

.PARAMETER WsusPort
    WSUS port: 8530 for HTTP (default) or 8531 for HTTPS.

.PARAMETER WsusSsl
    Connect to WSUS over HTTPS (use with -WsusPort 8531).

.PARAMETER SkipSiteHealth
    Don't check the SCCM servers themselves. By default, with -SiteServer, the analyzer also
    checks the infrastructure every PC depends on, across all sites it can see:
      - site status, component status (Critical/Warning) and site system status (incl. disk)
      - software update point sync: last success, last error, upstream
      - distribution point content that failed or is retrying
      - error status messages (DCOM/WinRM connections) with their details
      - the server logs over the admin shares (wsyncmgr, WCM, WSUSCtrl, distmgr, PkgXferMgr,
        policypv, hman, sitecomp, smsdbmon, rcmctrl, smsexec on site servers; WSUSCtrl and WSUS
        SoftwareDistribution.log on SUPs; mpcontrol, MP_Location, MP_GetPolicy,
        MP_RegistrationManager on MPs; smsdpprov on DPs), matched against known failure patterns
    Results go to SccmInfrastructure.html/.json in -OutputPath; problems that affect a PC (its
    site, SUP or MP) also appear in that PC's report and diagnosis.

.PARAMETER SiteHealthDays
    How many days of status messages and server log errors to look at (default 7).

.PARAMETER NoServerLogs
    Don't read the server logs over the admin shares (\\server\SMS_<site>\Logs, \\server\c$\...).
    Reading them needs local admin rights on the site systems and TCP 445.

.PARAMETER OutputPath
    Where reports are written. Default: .\UpdateHealthReports under the current folder.
    Each PC gets <PCNAME>_<timestamp>\UpdateHealthReport.html and analysis.json.

.PARAMETER Offline
    Don't download Microsoft data; use the copy cached by an earlier online run (see -CacheDir).
    Use this on a PC without internet after copying the Analyzer folder (including cache\).

.PARAMETER CacheDir
    Cache folder for Microsoft data. Default: the cache folder next to this script.

.PARAMETER CacheHours
    Re-download Microsoft data older than this many hours. Default 12.

.PARAMETER Open
    Open the HTML report (or index.html for several PCs) in the browser when finished.

.PARAMETER NoGui
    Don't show the results window. By default, when run interactively, a window pops up listing
    every system analyzed: OS and build, how many monthly updates it is behind, the latest KB it
    needs, .NET items to update and the problem counts. Select a system to see exactly what needs
    updating and why it isn't updating; buttons open the full HTML report.

.EXAMPLE
    .\Analyzer\Invoke-UpdateHealthAnalyzer.ps1 -InputPath C:\Bundles\UpdateHealth_PC123_20261124-101500.zip -SiteServer CM01 -Open

    One PC, compared with Microsoft's latest releases and the SCCM site on CM01; opens the report.

.EXAMPLE
    .\Analyzer\Invoke-UpdateHealthAnalyzer.ps1 -InputPath \\fileserver\it\UpdateHealth -SiteServer CM01.corp.example.com

    Every bundle in the share: one report per PC plus a summary index.html.

.EXAMPLE
    .\Analyzer\Invoke-UpdateHealthAnalyzer.ps1 -InputPath C:\Bundles\PC123.zip -SiteServer CM01 -WsusServer SUP01 -WsusPort 8531 -WsusSsl

    Also looks the device up in WSUS on the SUP over HTTPS.

.EXAMPLE
    .\Analyzer\Invoke-UpdateHealthAnalyzer.ps1 -SiteServer CM01, CM02 -Open

    No PCs: just checks the SCCM servers of both sites and opens SccmInfrastructure.html.

.EXAMPLE
    .\Analyzer\Invoke-UpdateHealthAnalyzer.ps1 -InputPath \\fileserver\it\UpdateHealth -SiteServer CM01, CM02, CM03 -SiteHealthDays 14

    Several sites: each PC is compared with its own site; server checks cover all three sites.

.EXAMPLE
    .\Analyzer\Invoke-UpdateHealthAnalyzer.ps1 -InputPath C:\Bundles\PC123.zip

    No SCCM access: Microsoft comparison and collected-log checks only.

.EXAMPLE
    .\Analyzer\Invoke-UpdateHealthAnalyzer.ps1 -InputPath C:\Bundles\PC123.zip -SiteServer CM01 -Offline

    On a PC with no internet, using Microsoft data cached by an earlier online run.

.NOTES
    UpdateHealthKit 1.3.0
#>
[CmdletBinding()]
param(
    [Parameter(Position = 0)][string[]]$InputPath,
    [string]$OutputPath,
    [string[]]$SiteServer,
    [string]$SiteCode,
    [ValidateSet('Auto', 'DCOM', 'WinRM', 'AdminService')][string]$SccmConnection = 'Auto',
    [System.Management.Automation.PSCredential]$Credential,
    [switch]$SkipCertificateCheck,
    [string]$WsusServer,
    [int]$WsusPort = 8530,
    [switch]$WsusSsl,
    [switch]$Offline,
    [string]$CacheDir,
    [ValidateRange(0, 8760)][int]$CacheHours = 12,
    [switch]$Open,
    [switch]$NoGui,
    [switch]$SkipSiteHealth,
    [ValidateRange(1, 90)][int]$SiteHealthDays = 7,
    [switch]$NoServerLogs,
    # Test hook used by CI: site health data from a file instead of live SMS Providers.
    [Parameter(DontShow = $true)][string]$SiteHealthTestData,
    # Test hook used by CI: show the window, click through every system, close after N seconds.
    [Parameter(DontShow = $true)][int]$GuiTestSeconds = 0
)

$ErrorActionPreference = 'Continue'
$ProgressPreference = 'SilentlyContinue'
$AnalyzerVersion = '1.3.0'
$Inv = [System.Globalization.CultureInfo]::InvariantCulture
$Win11Url = 'https://learn.microsoft.com/en-us/windows/release-health/windows11-release-information'
$Win10Url = 'https://learn.microsoft.com/en-us/windows/release-health/release-information'
$ServerUrls = @('https://learn.microsoft.com/en-us/windows/release-health/windows-server-release-info',
                'https://learn.microsoft.com/en-us/windows-server/get-started/windows-server-release-info')
$DotNetIndexUrls = @('https://builds.dotnet.microsoft.com/dotnet/release-metadata/releases-index.json',
                     'https://dotnetcli.blob.core.windows.net/dotnet/release-metadata/releases-index.json')

Add-Type -AssemblyName System.Web.Extensions
Add-Type -AssemblyName System.IO.Compression.FileSystem
try { [System.Net.ServicePointManager]::SecurityProtocol = [System.Net.ServicePointManager]::SecurityProtocol -bor [System.Net.SecurityProtocolType]::Tls12 } catch { }
try { if ([System.Net.WebRequest]::DefaultWebProxy) { [System.Net.WebRequest]::DefaultWebProxy.Credentials = [System.Net.CredentialCache]::DefaultCredentials } } catch { }

#region JSON helpers ------------------------------------------------------------------------
# Data is parsed with JavaScriptSerializer (Dictionary[string,object] / object[]), which has no
# 2 MB limit and keeps every value type. Functions return arrays with a leading comma so
# PowerShell doesn't unroll them.

function ConvertFrom-JsonText([string]$Text) {
    $ser = New-Object System.Web.Script.Serialization.JavaScriptSerializer
    $ser.MaxJsonLength = [int]::MaxValue
    $ser.RecursionLimit = 512
    return ,($ser.DeserializeObject($Text))
}

function jkey($o, [string]$k) {
    if ($null -eq $o -or -not ($o -is [System.Collections.IDictionary])) { return $null }
    $val = $o[$k]
    if ($null -ne $val) { return ,$val }
    foreach ($key in @($o.Keys)) { if ($key -eq $k) { return ,($o[$key]) } }
    return $null
}

function jget($o, [string]$p) {
    if (-not $p) { return ,$o }
    $cur = $o
    foreach ($part in $p.Split('.')) {
        $cur = jkey $cur $part
        if ($null -eq $cur) { return $null }
    }
    return ,$cur
}

function js($o, [string]$p) {
    $v = jget $o $p
    if ($null -eq $v) { return $null }
    if ($v -is [bool]) { if ($v) { return 'True' } else { return 'False' } }
    if ($v -is [datetime]) { return $v.ToLocalTime().ToString('yyyy-MM-dd HH:mm', $Inv) }
    if ($v -is [System.Collections.IDictionary]) { return $null }
    if ($v -is [System.Collections.IEnumerable] -and -not ($v -is [string])) { return $null }
    return [Convert]::ToString($v, $Inv)
}

function jl($o, [string]$p) {
    $v = jget $o $p
    if ($null -eq $v) { return $null }
    if ($v -is [int] -or $v -is [long]) { return [long]$v }
    if ($v -is [decimal] -or $v -is [double]) { return [long][math]::Truncate([double]$v) }
    $s = [Convert]::ToString($v, $Inv)
    $r = [long]0
    if ([long]::TryParse($s, [System.Globalization.NumberStyles]::Integer, $Inv, [ref]$r)) { return $r }
    $d = [double]0
    if ([double]::TryParse($s, [System.Globalization.NumberStyles]::Float, $Inv, [ref]$d)) { return [long][math]::Truncate($d) }
    return $null
}

function ji($o, [string]$p) {
    $l = jl $o $p
    if ($null -eq $l) { return $null }
    if ($l -gt [int]::MaxValue -or $l -lt [int]::MinValue) { return $null }
    return [int]$l
}

function jd($o, [string]$p) {
    $v = jget $o $p
    if ($null -eq $v) { return $null }
    $d = [double]0
    if ([double]::TryParse([Convert]::ToString($v, $Inv), [System.Globalization.NumberStyles]::Float, $Inv, [ref]$d)) { return $d }
    return $null
}

function jbn($o, [string]$p) {
    $v = jget $o $p
    if ($null -eq $v) { return $null }
    if ($v -is [bool]) { return $v }
    $s = ([Convert]::ToString($v, $Inv)).Trim()
    if ($s -eq '1' -or $s -eq 'true') { return $true }
    if ($s -eq '0' -or $s -eq 'false') { return $false }
    return $null
}

function jb($o, [string]$p) { return ((jbn $o $p) -eq $true) }

function ja($o, [string]$p) {
    $v = jget $o $p
    $list = New-Object System.Collections.Generic.List[object]
    if ($null -eq $v) { return ,$list }
    if ($v -is [string] -or $v -is [System.Collections.IDictionary]) { $list.Add($v); return ,$list }
    if ($v -is [System.Collections.IEnumerable]) { foreach ($x in $v) { if ($null -ne $x) { $list.Add($x) } }; return ,$list }
    $list.Add($v)
    return ,$list
}

# jae: same as ja but writes the items one by one, for use in pipelines and @(...).
# (ja returns the list as ONE object so that assignments keep it a list; piping or @()-wrapping
#  that single object would hand the whole list over as one item.)
function jae($o, [string]$p) { foreach ($x in (ja $o $p)) { $x } }

function jdict($o, [string]$p) {
    $v = jget $o $p
    if ($v -is [System.Collections.IDictionary]) { return ,$v }
    return $null
}

function ConvertTo-DateValue([string]$s) {
    if ([string]::IsNullOrWhiteSpace($s)) { return $null }
    $m = [regex]::Match($s, 'Date\((-?\d+)')
    if ($m.Success) { return ([datetime]'1970-01-01Z').ToUniversalTime().AddMilliseconds([long]$m.Groups[1].Value).ToLocalTime() }
    $dto = [DateTimeOffset]::MinValue
    if ([DateTimeOffset]::TryParse($s, $Inv, [System.Globalization.DateTimeStyles]::AssumeLocal, [ref]$dto)) { return $dto.LocalDateTime }
    $dt = [datetime]::MinValue
    if ([datetime]::TryParse($s, [ref]$dt)) { return $dt }
    return $null
}

function jt($o, [string]$p) {
    $v = jget $o $p
    if ($null -eq $v) { return $null }
    if ($v -is [datetime]) { return $v.ToLocalTime() }
    return (ConvertTo-DateValue ([Convert]::ToString($v, $Inv)))
}

function Fmt($d) { if ($null -eq $d) { return $null }; return ([datetime]$d).ToString('yyyy-MM-dd HH:mm', $Inv) }
function FmtDay($d) { if ($null -eq $d) { return $null }; return ([datetime]$d).ToString('yyyy-MM-dd', $Inv) }

function Short([string]$s, [int]$max) {
    if ($null -eq $s) { return $null }
    $s = ([regex]::Replace($s, '\s+', ' ')).Trim()
    if ($s.Length -le $max) { return $s }
    return $s.Substring(0, $max) + '...'
}

function Plural([int]$n, [string]$word) { if ($n -eq 1) { return "$n $word" } else { return "$n ${word}s" } }

#endregion

#region Versions, severities, error codes ---------------------------------------------------

function ConvertTo-Ver([string]$s) {
    if ([string]::IsNullOrWhiteSpace($s)) { return $null }
    $m = [regex]::Match($s, '^\s*(\d+)\.(\d+)(?:\.(\d+))?(?:\.(\d+))?')
    if (-not $m.Success) { return $null }
    try {
        $c = 0; $d = 0
        if ($m.Groups[3].Success) { $c = [int]$m.Groups[3].Value }
        if ($m.Groups[4].Success) { $d = [int]$m.Groups[4].Value }
        return New-Object System.Version([int]$m.Groups[1].Value, [int]$m.Groups[2].Value, $c, $d)
    }
    catch { return $null }
}

function Test-Preview([string]$s) { return ($null -ne $s -and $s.Contains('-')) }

function Compare-Ver([string]$x, [string]$y) {
    $a = ConvertTo-Ver $x; $b = ConvertTo-Ver $y
    if ($null -eq $a -and $null -eq $b) { return 0 }
    if ($null -eq $a) { return -1 }
    if ($null -eq $b) { return 1 }
    $c = $a.CompareTo($b)
    if ($c -ne 0) { return $c }
    $pa = Test-Preview $x; $pb = Test-Preview $y
    if ($pa -and -not $pb) { return -1 }
    if (-not $pa -and $pb) { return 1 }
    return 0
}

function Get-MaxVer($versions) {
    $best = $null
    foreach ($v in $versions) {
        if ([string]::IsNullOrEmpty($v)) { continue }
        if ($null -eq $best -or (Compare-Ver $v $best) -gt 0) { $best = $v }
    }
    return $best
}

function Get-Channel([string]$v) { $p = ConvertTo-Ver $v; if ($null -eq $p) { return $null }; return "$($p.Major).$($p.Minor)" }

$SevRank = @{ Critical = 0; High = 1; Medium = 2; Low = 3; Info = 4; OK = 5 }
function Get-SevRank([string]$s) { if ($s -and $SevRank.ContainsKey($s)) { return $SevRank[$s] }; return 5 }
function Get-SevName([string]$s) {
    foreach ($k in @('Critical', 'High', 'Medium', 'Low', 'Info', 'OK')) { if ($s -eq $k) { return $k } }
    return 'Info'
}

$KnownErrors = @{
    '80240022' = 'WU_E_ALL_UPDATES_FAILED: every update in the operation failed'
    '8024000B' = 'WU_E_CALL_CANCELLED: operation cancelled (often a restart or service stop mid-job)'
    '80240017' = 'WU_E_NOT_APPLICABLE: update not applicable to this device'
    '8024001E' = 'WU_E_SERVICE_STOP: the Windows Update service stopped'
    '8024002E' = 'WU_E_WU_DISABLED: access to an unmanaged server is not allowed (policy)'
    '80240FFF' = 'WU_E_UNEXPECTED: unexpected WUA error'
    '80244007' = 'WU_E_PT_SOAPCLIENT_SOAPFAULT: SOAP fault from WSUS (often needs WSUS cleanup/reindex or client re-sync)'
    '80244010' = 'WU_E_PT_EXCEEDED_MAX_SERVER_TRIPS: too many round trips to WSUS (large metadata / superseded updates)'
    '80244017' = 'WU_E_PT_HTTP_STATUS_DENIED: HTTP 401 from WSUS (authentication)'
    '80244018' = 'WU_E_PT_HTTP_STATUS_FORBIDDEN: HTTP 403 from WSUS (proxy or permissions)'
    '80244019' = 'WU_E_PT_HTTP_STATUS_NOT_FOUND: HTTP 404 from WSUS (wrong URL/port or IIS site down)'
    '8024401C' = 'WU_E_PT_HTTP_STATUS_REQUEST_TIMEOUT: WSUS request timed out'
    '8024401F' = 'WU_E_PT_HTTP_STATUS_SERVER_ERROR: HTTP 500 from WSUS'
    '80244021' = 'WU_E_PT_HTTP_STATUS_BAD_GATEWAY: HTTP 502 (proxy/gateway)'
    '80244022' = 'WU_E_PT_HTTP_STATUS_SERVICE_UNAVAIL: HTTP 503 - WSUS app pool on the SUP stopped/overloaded'
    '8024402C' = 'WU_E_PT_WINHTTP_NAME_NOT_RESOLVED: cannot resolve the WSUS/proxy name (DNS or proxy settings)'
    '8024402F' = 'WU_E_PT_ECP_SUCCEEDED_WITH_ERRORS: external cab processing had errors'
    '80246007' = 'WU_E_DM_NOTDOWNLOADED: update not downloaded'
    '80246008' = 'WU_E_DM_FAILTOCONNECTTOBITS: could not connect to BITS'
    '8024200B' = 'WU_E_UH_INSTALLERFAILURE: the update installer failed'
    '80242016' = 'WU_E_UH_POSTREBOOTUNEXPECTEDSTATE: unexpected state after reboot'
    '8024500C' = 'WU_E_REDIRECTOR_CONNECT_POLICY: connection to Windows Update blocked by policy'
    '80072EE2' = 'ERROR_INTERNET_TIMEOUT: connection timed out (firewall/proxy/server down)'
    '80072EE7' = 'ERROR_INTERNET_NAME_NOT_RESOLVED: server name could not be resolved'
    '80072EFD' = 'ERROR_INTERNET_CANNOT_CONNECT: cannot connect to the server'
    '80072EFE' = 'ERROR_INTERNET_CONNECTION_ABORTED: connection aborted'
    '80072F8F' = 'ERROR_INTERNET_SECURE_FAILURE: TLS/certificate failure (check clock, TLS settings, cert chain)'
    '80070005' = 'E_ACCESSDENIED: access denied'
    '8007000E' = 'E_OUTOFMEMORY: out of memory'
    '80070070' = 'ERROR_DISK_FULL: not enough disk space'
    '80070422' = 'ERROR_SERVICE_DISABLED: a required service is disabled'
    '80070643' = 'ERROR_INSTALL_FAILURE: fatal error during installation'
    '80070652' = 'ERROR_INSTALL_ALREADY_RUNNING: another installation is in progress'
    '800704EC' = 'ERROR_ACCESS_DISABLED_BY_POLICY: program blocked by group policy (AppLocker/SRP)'
    '800711C7' = 'ERROR_SYSTEM_INTEGRITY_POLICY_VIOLATION: blocked by Windows Defender Application Control'
    '80073712' = 'ERROR_SXS_COMPONENT_STORE_CORRUPT: component store corrupt (run DISM /RestoreHealth)'
    '800F081F' = 'CBS_E_SOURCE_MISSING: source files not found (DISM needs a /Source)'
    '800F0922' = 'CBS_E_INSTALLERS_FAILED: servicing failed (often EFI/recovery partition space or VPN)'
    '800F0831' = 'CBS_E_STORE_CORRUPTION: a prerequisite package is missing (store corruption)'
    '800B0109' = 'CERT_E_UNTRUSTEDROOT: certificate chain ends in an untrusted root'
    '80004005' = 'E_FAIL: unspecified error (for WUA source errors check Registry.pol corruption)'
    '8004100E' = 'WBEM_E_INVALID_NAMESPACE: WMI namespace missing (CCM namespace broken)'
    '80041010' = 'WBEM_E_INVALID_CLASS: WMI class missing'
    '80041013' = 'WBEM_E_PROVIDER_LOAD_FAILURE: WMI provider failed to load'
    '87D00215' = 'Item not found / client certificate missing (ConfigMgr)'
    '87D00324' = 'The application was not detected after installation completed'
    '87D00607' = 'Content not found (no DP has the content for this boundary)'
    '87D00664' = 'Updates handler job was cancelled'
    '87D00668' = 'Software update still detected as actionable after apply'
    '87D00692' = 'Group policy conflict: a GPO overrides the SCCM WSUS server setting'
    '87D01106' = 'Failed to verify the executable or build its command line (missing file)'
}

function ConvertTo-ErrorCode($v) {
    # Returns the code as 8 upper-case hex digits, or $null.
    if ($null -eq $v) { return $null }
    $s = ([Convert]::ToString($v, $Inv)).Trim()
    if ($s.Length -eq 0) { return $null }
    try {
        if ($s -match '^0x([0-9A-Fa-f]{1,8})$') { return ([Convert]::ToUInt32($Matches[1], 16)).ToString('X8') }
        $l = [long]0
        if ([long]::TryParse($s, [ref]$l)) { return ([uint32]($l -band [long]4294967295)).ToString('X8') }
    }
    catch { }
    return $null
}

function Get-ErrorText($v) {
    $hex = ConvertTo-ErrorCode $v
    if ($null -eq $hex -or $hex -eq '00000000') { return $null }
    if ($KnownErrors.ContainsKey($hex)) { return "0x$hex $($KnownErrors[$hex])" }
    if ($hex.StartsWith('8007')) {
        try { return "0x$hex " + (New-Object System.ComponentModel.Win32Exception([Convert]::ToInt32($hex.Substring(4), 16))).Message } catch { }
    }
    return "0x$hex"
}

function Find-ErrorCodes([string]$text) {
    # Writes each 0xXXXXXXXX code found in the text (enumerated, so it pipes naturally).
    if (-not $text) { return }
    foreach ($m in [regex]::Matches($text, '0x[0-9A-Fa-f]{8}')) { '0x' + $m.Value.Substring(2).ToUpperInvariant() }
}

function Get-FixForCodes($codes) {
    $set = @{}
    foreach ($s in $codes) { $h = ConvertTo-ErrorCode $s; if ($h) { $set[$h] = $true } }
    $tips = New-Object System.Collections.Generic.List[string]
    if ($set['80244022'] -or $set['8024401C'] -or $set['8024401F'] -or $set['80244010']) { $tips.Add('SUP/WSUS is overloaded or its IIS app pool is stopping: raise WsusPool private memory limit (0 or 8 GB+) and queue length, run WSUS cleanup/decline superseded updates') }
    if ($set['8024402C'] -or $set['80072EE2'] -or $set['80072EFD'] -or $set['80072EE7']) { $tips.Add("Device can't reach the SUP: check DNS, proxy (netsh winhttp show proxy), firewall to port 8530/8531, VPN split tunnel") }
    if ($set['80072F8F'] -or $set['800B0109']) { $tips.Add('TLS/certificate failure: check the clock, TLS 1.2 settings, and the SUP certificate chain') }
    if ($set['80073712'] -or $set['800F081F'] -or $set['800F0831']) { $tips.Add('Component store corruption: DISM /Online /Cleanup-Image /RestoreHealth then sfc /scannow') }
    if ($set['800F0922']) { $tips.Add('Check free space on the EFI/recovery partitions and disconnect VPN during install') }
    if ($set['80070070']) { $tips.Add('Free disk space') }
    if ($set['800704EC'] -or $set['800711C7']) { $tips.Add('Installer blocked by AppLocker/WDAC: allow ccmcache, CCM and SoftwareDistribution paths or Microsoft-signed publishers') }
    if ($set['80070643'] -or $set['8024200B']) { $tips.Add("Installer failure: check CBS.log / the update's MSI log; retry after a restart") }
    if ($set['80240022']) { $tips.Add('All updates failed: look at the individual update errors in WUAHandler.log/UpdatesHandler.log') }
    if ($set['80244007']) { $tips.Add('SOAP fault from WSUS: run WSUS cleanup/reindex; on the client reset SoftwareDistribution') }
    if ($tips.Count -eq 0) { $tips.Add('Look up the error in WUAHandler.log/UpdatesHandler.log and CBS.log; a reset of SoftwareDistribution and catroot2 followed by a scan cycle fixes many transient failures') }
    return (($tips -join '. ') + '.')
}

$EvalStates = @('None', 'Available', 'Submitted', 'Detecting', 'PreDownload', 'Downloading', 'WaitInstall', 'Installing',
    'PendingSoftReboot', 'PendingHardReboot', 'WaitReboot', 'Verifying', 'InstallComplete', 'Error',
    'WaitServiceWindow', 'WaitUserLogon', 'WaitUserLogoff', 'WaitJobUserLogon', 'WaitUserReconnect',
    'PendingUserLogoff', 'PendingUpdate', 'WaitingRetry', 'WaitPresModeOff', 'WaitForOrchestration')
function Get-EvalStateName($s) {
    if ($null -eq $s) { return $null }
    $i = [int]$s
    if ($i -ge 0 -and $i -lt $EvalStates.Count) { return $EvalStates[$i] }
    return [string]$i
}

function Get-WindowTypeName([string]$id) {
    switch ($id) {
        '1' { return 'All deployments' }
        '2' { return 'Programs' }
        '3' { return 'Reboot required' }
        '4' { return 'Software updates' }
        '5' { return 'Task sequences' }
        '6' { return 'Non-working hours' }
        default { return $id }
    }
}

$SignatureFixes = @{
    SCAN_FAILED       = 'Decode the error code in WUAHandler.log/ScanAgent.log. 0x80244022/0x8024401C = SUP WSUS app pool problems; 0x8024402C/0x80072EE2 = name resolution, proxy or firewall to the SUP (8530/8531).'
    GPO_CONFLICT      = "Find the GPO that sets 'Specify intranet Microsoft update service location' (gpresult /h) and remove it from SCCM-managed devices, or make it match the SUP. Then gpupdate /force and run the Software Updates Scan Cycle."
    WUA_SOURCE        = 'Usually a corrupt Registry.pol or broken WUA: rename C:\Windows\System32\GroupPolicy\Machine\Registry.pol, gpupdate /force, reset SoftwareDistribution/catroot2, restart CcmExec, trigger a scan.'
    INSTALL_FAIL      = 'Check the error code in UpdatesHandler.log/WUAHandler.log and CBS.log. Common fixes: free disk space, DISM /RestoreHealth, restart and retry, check AppLocker blocks.'
    NO_SERVICE_WINDOW = "Check maintenance windows on the device's collections (see SCCM server view). Make sure an 'All deployments' or 'Software updates' window exists and is long enough, or allow installs outside maintenance windows."
    CONTENT           = "Confirm the device's boundary group has a DP holding the update deployment package; check CAS.log, LocationServices.log and DataTransferService.log for the content ID."
    MP_COMM           = 'Check MP health (mpcontrol.log on the MP), client certificate/PKI, proxy and firewall from the client to the MP; test http(s)://<MP>/sms_mp/.sms_aut?mplist.'
    CERT              = 'Check the client certificate in the LocalMachine\SMS store (self-signed) or the PKI client auth cert; verify the clock and CRL access. Re-key: stop CcmExec, delete the SMS certificates, start CcmExec.'
    REGISTRATION      = "The client isn't registered/approved: approve it in the console, verify boundary/site assignment, review ClientIDManagerStartup.log; reinstall if the identity is corrupt."
    POLICY            = 'Trigger Machine Policy Retrieval & Evaluation; if it keeps failing, reset policy (SMS_Client ResetPolicy) and check PolicyAgent.log.'
    REBOOT            = 'Restart the device so pending updates can finish.'
    APPLOCKER         = 'Installers are blocked by AppLocker/WDAC (0x800704EC/0x800711C7). Add allow rules for C:\Windows\ccmcache\*, C:\Windows\CCM\* and C:\Windows\SoftwareDistribution\Download\* or Microsoft publisher rules for MSI/EXE/script.'
    WMI               = 'Check WMI: winmgmt /verifyrepository (salvage if inconsistent), then repair the client (ccmsetup /forceinstall or ccmrepair.exe).'
    APP_FAIL          = 'Review AppEnforce.log for the exit code and the detection method of the failing application.'
    REBOOT_SUPPRESSED = 'Someone postponed the restart or the deployment suppresses it (common for server collections). Restart the device in a window you control, or change the deployment / client settings restart behaviour.'
    DISK_SPACE        = 'Free disk space on the system drive and/or raise the client cache size; clear old ccmcache content (Configuration Manager applet > Cache > Delete Files).'
    BUSY              = 'Another installer was running (Windows Installer allows one at a time). Find the stuck msiexec/TiWorker process (see Deeper diagnostics), let it finish or restart the device, then retry.'
    MAX_RUNTIME       = "The update's maximum run time is longer than the maintenance window, so it never starts. Lengthen the window or lower the update's Maximum run time (Software Library > update > Properties)."
    BATTERY           = 'Laptop was on battery; installs wait for AC power. Plug it in, or change the deployment to allow installs on battery.'
}

#endregion

#region Microsoft data (cached downloads) ---------------------------------------------------

if (-not $CacheDir) { $CacheDir = Join-Path $PSScriptRoot 'cache' }
try { New-Item -ItemType Directory -Path $CacheDir -Force | Out-Null } catch { }
$script:CacheNotes = New-Object System.Collections.Generic.List[string]
$script:CacheSources = @{}

function Get-WebText([string]$Url) {
    $req = [System.Net.HttpWebRequest]::Create($Url)
    $req.UserAgent = "UpdateHealthKit/$AnalyzerVersion"
    $req.Timeout = 30000
    $req.ReadWriteTimeout = 60000
    $req.AutomaticDecompression = [System.Net.DecompressionMethods]::GZip -bor [System.Net.DecompressionMethods]::Deflate
    $req.UseDefaultCredentials = $true
    if ($req.Proxy) { $req.Proxy.Credentials = [System.Net.CredentialCache]::DefaultCredentials }
    $resp = $req.GetResponse()
    try {
        $sr = New-Object System.IO.StreamReader($resp.GetResponseStream(), [System.Text.Encoding]::UTF8)
        return $sr.ReadToEnd()
    }
    finally { $resp.Close() }
}

function Get-CachedText([string]$Name, [string[]]$Urls) {
    $file = Join-Path $CacheDir $Name
    if (-not $Offline) {
        if ((Test-Path -LiteralPath $file) -and ((Get-Date) - (Get-Item -LiteralPath $file).LastWriteTime).TotalHours -lt $CacheHours) {
            $script:CacheSources[$Name] = 'cache (downloaded ' + (Get-Item -LiteralPath $file).LastWriteTime.ToString('yyyy-MM-dd HH:mm') + ')'
            return [System.IO.File]::ReadAllText($file)
        }
        foreach ($u in $Urls) {
            if (-not $u) { continue }
            try {
                $text = Get-WebText $u
                try { [System.IO.File]::WriteAllText($file, $text, (New-Object System.Text.UTF8Encoding($false))) } catch { }
                $script:CacheSources[$Name] = 'live download ' + (Get-Date).ToString('yyyy-MM-dd HH:mm') + " from $u"
                return $text
            }
            catch {
                $ex = $_.Exception; if ($ex.InnerException) { $ex = $ex.InnerException }
                $script:CacheNotes.Add("Download failed for ${u}: $($ex.Message)")
            }
        }
    }
    if (Test-Path -LiteralPath $file) {
        $stamp = (Get-Item -LiteralPath $file).LastWriteTime.ToString('yyyy-MM-dd HH:mm')
        $script:CacheSources[$Name] = "cached copy from $stamp (live download not used)"
        $script:CacheNotes.Add("Using cached copy of $Name from $stamp")
        return [System.IO.File]::ReadAllText($file)
    }
    $script:CacheSources[$Name] = 'unavailable'
    return $null
}

function Get-SourceText([string]$Name) { if ($script:CacheSources.ContainsKey($Name)) { return $script:CacheSources[$Name] }; return 'not loaded' }

function ConvertFrom-HtmlCell([string]$html) {
    $s = [regex]::Replace([string]$html, '<[^>]+>', ' ')
    $s = [System.Net.WebUtility]::HtmlDecode($s)
    return ([regex]::Replace($s, '\s+', ' ')).Trim()
}

function Find-HeaderIndex($header, [string]$name) {
    for ($i = 0; $i -lt $header.Count; $i++) { if ($header[$i] -eq $name) { return $i } }
    for ($i = 0; $i -lt $header.Count; $i++) { if ($header[$i].IndexOf($name, [StringComparison]::OrdinalIgnoreCase) -ge 0) { return $i } }
    return -1
}

function Get-Cell($row, [int]$i) { if ($i -ge 0 -and $i -lt $row.Count) { return $row[$i] }; return $null }

$script:WinVersions = New-Object System.Collections.Generic.List[object]
$script:WinReleases = @{}

function ConvertTo-UpdateType([string]$raw) {
    if ([string]::IsNullOrWhiteSpace($raw)) { return 'Unknown' }
    $s = $raw.Trim()
    if ($s -match 'OOB') { return 'OOB' }
    if ($s -match '(^|\s)B$') { return 'B' }
    if ($s -match '(^|\s)[CD]$') { return 'Preview' }
    return 'Unknown'
}

function Read-WindowsReleaseHtml([string]$Html, [string]$Family) {
    if (-not $Html) { return }
    $opt = [System.Text.RegularExpressions.RegexOptions]::IgnoreCase
    $headings = @(foreach ($m in [regex]::Matches($Html, '<h2[^>]*>([\s\S]*?)</h2>', $opt)) { [pscustomobject]@{ Index = $m.Index; Text = (ConvertFrom-HtmlCell $m.Groups[1].Value) } })
    $marks = @(foreach ($m in [regex]::Matches($Html, 'Version\s+([0-9]{2}H[0-9]|[0-9]{4}|LTSC\s?\d{4})\s*\(OS build (\d{5})\)', $opt)) { [pscustomobject]@{ Index = $m.Index; Name = $m.Groups[1].Value } })

    foreach ($t in [regex]::Matches($Html, '<table[\s\S]*?</table>', $opt)) {
        $section = ''
        foreach ($h in $headings) { if ($h.Index -lt $t.Index) { $section = $h.Text } else { break } }
        $versionName = $null
        foreach ($mk in $marks) { if ($mk.Index -lt $t.Index) { $versionName = $mk.Name } else { break } }

        $header = $null
        $rows = New-Object System.Collections.Generic.List[object]
        foreach ($tr in [regex]::Matches($t.Value, '<tr[\s\S]*?</tr>', $opt)) {
            $cells = New-Object System.Collections.Generic.List[string]
            $isHeader = $false
            foreach ($cm in [regex]::Matches($tr.Value, '<t([hd])[^>]*>([\s\S]*?)</t[hd]>', $opt)) {
                if ($cm.Groups[1].Value -eq 'h') { $isHeader = $true }
                $cells.Add((ConvertFrom-HtmlCell $cm.Groups[2].Value))
            }
            if ($cells.Count -eq 0) { continue }
            if ($null -eq $header -and $isHeader) { $header = $cells; continue }
            $rows.Add($cells)
        }
        if ($null -eq $header) { continue }
        $hotpatch = ($section -match 'hotpatch') -or (@($header | Where-Object { $_ -match 'hotpatch' }).Count -gt 0)

        if ((Find-HeaderIndex $header 'Latest build') -ge 0) {
            # Summary table: version, servicing option, end-of-servicing dates, latest build
            $iVer = Find-HeaderIndex $header 'Version'
            $iSvc = Find-HeaderIndex $header 'Servicing option'
            $iAvail = Find-HeaderIndex $header 'Availability date'
            $iHome = -1; $iEnt = -1; $iExt = -1
            for ($i = 0; $i -lt $header.Count; $i++) {
                $hh = $header[$i]
                if ($iHome -lt 0 -and $hh -match 'Home') { $iHome = $i }
                elseif ($iEnt -lt 0 -and $hh -match 'Enterprise' -and ($hh -match 'End' -or $hh -match 'support')) { $iEnt = $i }
                if ($iExt -lt 0 -and $hh -match 'Extended') { $iExt = $i }
            }
            if ($iExt -ge 0) { $iEnt = $iExt }
            if ($iEnt -lt 0) { for ($i = 0; $i -lt $header.Count; $i++) { if ($i -ne $iHome -and $header[$i] -match 'End of') { $iEnt = $i; break } } }
            $iLatestUpd = Find-HeaderIndex $header 'Latest update'
            $iLatestRev = Find-HeaderIndex $header 'Latest revision date'
            $iLatestBuild = Find-HeaderIndex $header 'Latest build'
            foreach ($row in $rows) {
                $lb = Get-Cell $row $iLatestBuild
                if (-not $lb) { continue }
                $bm = [regex]::Match($lb, '(\d{5})\.(\d+)')
                if (-not $bm.Success) { continue }
                $channel = Get-Cell $row $iSvc
                $verCell = $(if ($iVer -ge 0) { Get-Cell $row $iVer } else { Get-Cell $row 0 })
                $script:WinVersions.Add([pscustomobject]@{
                        Family = $Family; Version = $verCell; Channel = $channel; Availability = (Get-Cell $row $iAvail)
                        EosHomePro = (Get-Cell $row $iHome); EosEnterprise = (Get-Cell $row $iEnt)
                        LatestUpdate = (Get-Cell $row $iLatestUpd); LatestRevisionDate = (Get-Cell $row $iLatestRev)
                        Major = [int]$bm.Groups[1].Value; LatestUbr = [int]$bm.Groups[2].Value
                        IsLtsc = ([string]$channel -match 'Long|LTSC|LTSB')
                    })
            }
            continue
        }
        if ($hotpatch) { continue }

        $iBuild = Find-HeaderIndex $header 'Build'
        $iKb = Find-HeaderIndex $header 'KB article'
        if ($iKb -lt 0) { $iKb = Find-HeaderIndex $header 'KB' }
        if ($iBuild -lt 0 -or $iKb -lt 0) { continue }
        $iType = Find-HeaderIndex $header 'Update type'
        $iDate = Find-HeaderIndex $header 'Availability date'
        if ($iDate -lt 0) { $iDate = Find-HeaderIndex $header 'date' }
        foreach ($row in $rows) {
            if ($row.Count -le [math]::Max($iBuild, $iKb)) { continue }
            if (@($row | Where-Object { $_ -match 'hotpatch' }).Count -gt 0) { continue }
            $bm = [regex]::Match($row[$iBuild], '^(\d{5})\.(\d+)')
            if (-not $bm.Success) { continue }
            $km = [regex]::Match($row[$iKb], 'KB\s?(\d{6,8})', $opt)
            if (-not $km.Success) { continue }
            $major = [int]$bm.Groups[1].Value
            $ubrVal = [int]$bm.Groups[2].Value
            $relKey = "$Family|$major"
            if (-not $script:WinReleases.ContainsKey($relKey)) { $script:WinReleases[$relKey] = New-Object System.Collections.Generic.List[object] }
            if (@($script:WinReleases[$relKey] | Where-Object { $_.Ubr -eq $ubrVal }).Count -gt 0) { continue }
            $rawType = Get-Cell $row $iType
            $dateText = Get-Cell $row $iDate
            $dv = $null; $tmp = [datetime]::MinValue
            if ([datetime]::TryParse([string]$dateText, $Inv, [System.Globalization.DateTimeStyles]::None, [ref]$tmp)) { $dv = $tmp }
            $script:WinReleases[$relKey].Add([pscustomobject]@{
                    Major = $major; Ubr = $ubrVal; Kb = 'KB' + $km.Groups[1].Value; Date = $dateText; DateValue = $dv
                    RawType = $rawType; Type = (ConvertTo-UpdateType $rawType); VersionName = $versionName; BuildText = "$major.$ubrVal"
                })
        }
    }
}

function Find-WinVersion([string]$Family, [int]$Major, [bool]$Ltsc) {
    $cands = @($script:WinVersions | Where-Object { $_.Family -eq $Family -and $_.Major -eq $Major })
    if ($cands.Count -eq 0) { return $null }
    if ($Family -eq 'Server') { return ($cands | Sort-Object { [string]$_.Availability } | Select-Object -First 1) }
    $pick = @($cands | Where-Object { $_.IsLtsc -eq $Ltsc }) | Select-Object -First 1
    if ($pick) { return $pick }
    return $cands[0]
}

function Get-WinReleases([string]$Family, [int]$Major) {
    # Releases for this OS family and build, newest first. Windows 10 LTSB 2016 / LTSC 2019 share
    # their monthly KBs with Server 2016 / 2019, so fall back to the other family's history.
    $key = "$Family|$Major"
    if (-not $script:WinReleases.ContainsKey($key)) {
        $other = $(if ($Family -eq 'Server') { 'Client' } else { 'Server' })
        $key = "$other|$Major"
        if ($Major -eq 26100 -or -not $script:WinReleases.ContainsKey($key)) { return ,(New-Object System.Collections.Generic.List[object]) }
    }
    $l = New-Object System.Collections.Generic.List[object]
    foreach ($x in ($script:WinReleases[$key] | Sort-Object Ubr -Descending)) { $l.Add($x) }
    return ,$l
}

function Get-NewestWinVersion([string]$Family, [bool]$Windows11) {
    if ($Family -eq 'Server') {
        return ($script:WinVersions | Where-Object { $_.Family -eq 'Server' -and $_.IsLtsc } |
            Sort-Object { [string]$_.Availability } -Descending | Select-Object -First 1)
    }
    return ($script:WinVersions | Where-Object { $_.Family -eq 'Client' -and (($_.Major -ge 22000) -eq $Windows11) -and -not $_.IsLtsc } |
        Sort-Object { [string]$_.Availability } -Descending | Select-Object -First 1)
}

$ServerNames = @{ 14393 = 'Windows Server 2016'; 17763 = 'Windows Server 2019'; 20348 = 'Windows Server 2022'; 25398 = 'Windows Server, version 23H2'; 26100 = 'Windows Server 2025' }
# How each Windows Server version's cumulative update is titled in the SCCM/WSUS catalog
$ServerCuNames = @{ 14393 = 'Windows Server 2016'; 17763 = 'Windows Server 2019'; 20348 = 'Microsoft server operating system version 21H2'
                    25398 = 'Microsoft server operating system version 23H2'; 26100 = 'Microsoft server operating system version 24H2' }

$script:DotNetChannels = @{}

function Read-DotNetIndex {
    $text = Get-CachedText 'dotnet-releases-index.json' $DotNetIndexUrls
    if (-not $text) { return }
    try {
        $root = ConvertFrom-JsonText $text
        foreach ($item in (ja $root 'releases-index')) {
            $ch = js $item 'channel-version'
            if (-not $ch) { continue }
            $script:DotNetChannels[$ch] = [pscustomobject]@{
                Channel = $ch; LatestRelease = (js $item 'latest-release'); LatestRuntime = (js $item 'latest-runtime')
                LatestSdk = (js $item 'latest-sdk'); SupportPhase = (js $item 'support-phase'); EolDate = (js $item 'eol-date')
                ReleaseType = (js $item 'release-type'); ReleasesUrl = [string](jkey $item 'releases.json')
                ReleasesLoaded = $false; Releases = (New-Object System.Collections.Generic.List[object])
            }
        }
    }
    catch { $script:CacheNotes.Add(".NET releases index could not be parsed: $($_.Exception.Message)") }
}

function Test-ChannelEol($ch) {
    if ($ch.SupportPhase -eq 'eol') { return $true }
    $d = [datetime]::MinValue
    return ([datetime]::TryParse([string]$ch.EolDate, $Inv, [System.Globalization.DateTimeStyles]::None, [ref]$d) -and $d.Date -lt (Get-Date).Date)
}

function Get-DotNetChannel([string]$Channel) {
    if (-not $Channel -or -not $script:DotNetChannels.ContainsKey($Channel)) { return $null }
    $ch = $script:DotNetChannels[$Channel]
    if ($ch.ReleasesLoaded) { return $ch }
    $ch.ReleasesLoaded = $true
    if (-not $ch.ReleasesUrl) { return $ch }
    $alt = $ch.ReleasesUrl.Replace('https://builds.dotnet.microsoft.com', 'https://dotnetcli.blob.core.windows.net')
    $text = Get-CachedText "dotnet-$Channel-releases.json" @($ch.ReleasesUrl, $(if ($alt -ne $ch.ReleasesUrl) { $alt } else { $null }))
    if (-not $text) { return $ch }
    try {
        $root = ConvertFrom-JsonText $text
        foreach ($r in (ja $root 'releases')) {
            $sdks = New-Object System.Collections.Generic.List[string]
            foreach ($s in (ja $r 'sdks')) { $v = js $s 'version'; if ($v -and -not $sdks.Contains($v)) { $sdks.Add($v) } }
            $one = js $r 'sdk.version'; if ($one -and -not $sdks.Contains($one)) { $sdks.Add($one) }
            $ch.Releases.Add([pscustomobject]@{
                    Version = (js $r 'release-version'); Date = (js $r 'release-date'); Security = (jb $r 'security')
                    CveCount = (ja $r 'cve-list').Count; Runtime = (js $r 'runtime.version')
                    AspNetCore = (js $r 'aspnetcore-runtime.version'); WindowsDesktop = (js $r 'windowsdesktop.version'); Sdks = $sdks
                })
        }
    }
    catch { $script:CacheNotes.Add(".NET $Channel releases.json could not be parsed: $($_.Exception.Message)") }
    return $ch
}

function Get-ReleaseComponent($rel, [string]$Kind) {
    switch ($Kind) {
        'Runtime' { return $rel.Runtime }
        'AspNetCore' { return $rel.AspNetCore }
        'WindowsDesktop' { return $rel.WindowsDesktop }
        default { return $null }
    }
}

function Get-NewestLts {
    return (Get-MaxVer @($script:DotNetChannels.Values | Where-Object {
                $_.ReleaseType -eq 'lts' -and -not (Test-ChannelEol $_) -and $_.SupportPhase -ne 'preview' -and $_.SupportPhase -ne 'go-live'
            } | ForEach-Object { $_.Channel }))
}

#endregion

#region SCCM SMS Provider (WMI over DCOM) and WSUS -----------------------------------------

$script:Sms = $null   # @{ Server; SiteCode; SiteVersion; Namespace; Error; Connected }

# The SMS Provider can be reached three ways. -SccmConnection Auto tries them in order:
#   DCOM          Get-WmiObject, like the SCCM console (TCP 135 + dynamic RPC ports)
#   WinRM         CIM over WS-Man (TCP 5985), when DCOM/RPC is blocked by a firewall
#   AdminService  SCCM REST API https://<server>/AdminService (TCP 443)
function Invoke-AdminService([string]$Path) {
    $url = $script:Sms.Base + $Path
    $all = New-Object System.Collections.Generic.List[object]
    $guard = 0
    while ($url -and $guard -lt 500) {
        $guard++
        $p = @{ Uri = $url; Method = 'Get'; ErrorAction = 'Stop' }
        if ($script:Sms.Credential) { $p.Credential = $script:Sms.Credential } else { $p.UseDefaultCredentials = $true }
        $r = Invoke-RestMethod @p
        if ($null -ne $r.value) { foreach ($x in @($r.value)) { $all.Add($x) } }
        $url = $r.'@odata.nextLink'
    }
    return ,$all
}

function ConvertTo-ODataQuery([string]$Wql) {
    # Translates the simple WQL used here (SELECT cols FROM Class WHERE a = 'x' OR b LIKE '%y%' AND c = 1)
    # into an AdminService OData path: Class?$select=...&$filter=...
    $m = [regex]::Match($Wql, '^\s*SELECT\s+(?<cols>.+?)\s+FROM\s+(?<cls>\w+)(?:\s+WHERE\s+(?<where>.+?))?\s*$', 'IgnoreCase')
    if (-not $m.Success) { throw "Query not supported over AdminService: $Wql" }
    $parts = New-Object System.Collections.Generic.List[string]
    $cols = $m.Groups['cols'].Value.Trim()
    if ($cols -ne '*') { $parts.Add('$select=' + ((($cols -split '\s*,\s*') | ForEach-Object { $_.Trim() }) -join ',')) }
    if ($m.Groups['where'].Success) {
        $unq = { param([string]$q) ($q -replace "\\'", "''") -replace '\\\\', '\' }
        $f = $m.Groups['where'].Value
        $f = [regex]::Replace($f, "(\w+)\s+LIKE\s+'%((?:\\'|[^'])*)%'", { param($mm) "contains($($mm.Groups[1].Value),'" + (& $unq $mm.Groups[2].Value) + "')" }, 'IgnoreCase')
        $ops = @{ '=' = 'eq'; '<>' = 'ne'; '!=' = 'ne'; '>=' = 'ge'; '<=' = 'le'; '>' = 'gt'; '<' = 'lt' }
        $f = [regex]::Replace($f, "(\w+)\s*(<>|!=|>=|<=|=|>|<)\s*('(?:\\'|[^'])*'|-?\d+|true|false)", {
                param($mm)
                $v = $mm.Groups[3].Value
                if ($v.StartsWith("'")) { $v = "'" + (& $unq $v.Substring(1, $v.Length - 2)) + "'" }
                elseif ($v -match '^(true|false)$') { $v = $v.ToLowerInvariant() }
                "$($mm.Groups[1].Value) $($ops[$mm.Groups[2].Value]) $v"
            }, 'IgnoreCase')
        $f = [regex]::Replace($f, '\s+OR\s+', ' or ', 'IgnoreCase')
        $f = [regex]::Replace($f, '\s+AND\s+', ' and ', 'IgnoreCase')
        $parts.Add('$filter=' + [Uri]::EscapeDataString($f))
    }
    $path = $m.Groups['cls'].Value
    if ($parts.Count -gt 0) { $path += '?' + ($parts -join '&') }
    return $path
}

function Invoke-SmsQuery([string]$Wql) {
    switch ($script:Sms.Mode) {
        'WinRM' { return (Get-CimInstance -CimSession $script:Sms.Cim -Namespace $script:Sms.Namespace -Query $Wql -ErrorAction Stop) }
        'AdminService' { foreach ($x in (Invoke-AdminService (ConvertTo-ODataQuery $Wql))) { $x }; return }
        default {
            $p = @{ ComputerName = $script:Sms.Server; Namespace = $script:Sms.Namespace; Query = $Wql; ErrorAction = 'Stop'
                    Authentication = 'PacketPrivacy'; Impersonation = 'Impersonate'; EnableAllPrivileges = $true }
            if ($script:Sms.Credential) { $p.Credential = $script:Sms.Credential }
            return (Get-WmiObject @p)
        }
    }
}

function Get-SmsProp($o, [string]$Name) {
    if ($null -eq $o) { return $null }
    try {
        if ($o -is [System.Management.ManagementBaseObject]) { $v = $o.Properties[$Name].Value; return ,$v }
        if ($o -is [Microsoft.Management.Infrastructure.CimInstance]) { $cp = $o.CimInstanceProperties[$Name]; if ($cp) { return ,($cp.Value) }; return $null }
        $pp = $o.PSObject.Properties[$Name]
        if ($pp) { return ,($pp.Value) }
        return $null
    }
    catch { return $null }
}

function Get-SmsFull($o, [string]$Class, [string]$KeyProp) {
    # Re-reads one instance so lazy properties (AssignedCIs, ServiceWindows) are filled in.
    switch ($script:Sms.Mode) {
        'WinRM' { try { return ,(Get-CimInstance -CimSession $script:Sms.Cim -InputObject $o -ErrorAction Stop) } catch { return ,$o } }
        'AdminService' {
            $k = Get-SmsProp $o $KeyProp
            $kt = $(if ($k -is [string]) { "'" + $k.Replace("'", "''") + "'" } else { [string]$k })
            try { $r = Invoke-AdminService ("$Class(" + [Uri]::EscapeDataString($kt) + ')'); if ($r.Count -gt 0) { return ,$r[0] } } catch { }
            return ,$o
        }
        default { try { $o.Get() } catch { }; return ,$o }
    }
}

function Get-SmsStr($o, [string]$Name) { $v = Get-SmsProp $o $Name; if ($null -eq $v) { return $null }; return [Convert]::ToString($v, $Inv) }

function ConvertFrom-WmiDate([string]$s, [bool]$AssumeUtc) {
    if (-not $s -or $s.Length -lt 14) { return $null }
    try {
        if ($s.Contains('***')) {
            $d = [datetime]::ParseExact($s.Substring(0, 14), 'yyyyMMddHHmmss', $Inv)
            if ($d.Year -lt 1980) { return $null }
            if ($AssumeUtc) { return [datetime]::SpecifyKind($d, [DateTimeKind]::Utc).ToLocalTime() }
            return $d
        }
        $r = [System.Management.ManagementDateTimeConverter]::ToDateTime($s)
        if ($r.Year -lt 1980) { return $null }
        return $r
    }
    catch { return $null }
}

function Get-SmsDate($o, [string]$Name, [bool]$AssumeUtc) {
    $v = Get-SmsProp $o $Name
    if ($null -eq $v) { return $null }
    if ($v -is [datetime]) { if ($v.Year -lt 1980) { return $null }; return $v }   # WinRM/CIM already converts
    $s = [Convert]::ToString($v, $Inv)
    if ($s -match '^\d{14}\.') { return (ConvertFrom-WmiDate $s $AssumeUtc) }          # DCOM
    $d = ConvertTo-DateValue $s                                                         # AdminService ISO 8601
    if ($d -and $d.Year -lt 1980) { return $null }
    return $d
}

function Protect-Wql([string]$s) { return ([string]$s).Replace('\', '\\').Replace("'", "\'") }

function Split-Batch($Items, [int]$Size) {
    $all = @($Items)
    $out = New-Object System.Collections.Generic.List[object]
    for ($i = 0; $i -lt $all.Count; $i += $Size) { $out.Add(@($all[$i..([math]::Min($i + $Size, $all.Count) - 1)])) }
    return ,$out
}

function Test-TcpPort([string]$HostName, [int]$Port, [int]$TimeoutMs = 3000) {
    $client = New-Object System.Net.Sockets.TcpClient
    try {
        $iar = $client.BeginConnect($HostName, $Port, $null, $null)
        if ($iar.AsyncWaitHandle.WaitOne($TimeoutMs)) { $client.EndConnect($iar); return $true }
        return $false
    }
    catch { return $false }
    finally { $client.Close() }
}

function Connect-SmsProvider([string]$Server, [string]$Code, [string]$Mode, $Credential) {
    $script:Sms = @{ Server = $Server; SiteCode = $Code; SiteVersion = $null; Namespace = $null; Error = $null; Connected = $false
                     Mode = $null; Cim = $null; Base = $null; Credential = $Credential; Attempts = (New-Object System.Collections.Generic.List[string]) }
    $modes = $(if ($Mode -and $Mode -ne 'Auto') { @($Mode) } else { @('DCOM', 'WinRM', 'AdminService') })
    foreach ($m in $modes) {
        $script:Sms.Mode = $m
        $script:Sms.SiteCode = $Code
        try {
            switch ($m) {
                'DCOM' {
                    if (-not $script:Sms.SiteCode) {
                        $p = @{ ComputerName = $Server; Namespace = 'root\SMS'; Class = 'SMS_ProviderLocation'; Filter = 'ProviderForLocalSite = true'
                                ErrorAction = 'Stop'; Authentication = 'PacketPrivacy'; Impersonation = 'Impersonate' }
                        if ($Credential) { $p.Credential = $Credential }
                        $loc = @(Get-WmiObject @p)
                        if ($loc.Count -gt 0) { $script:Sms.SiteCode = [string]$loc[0].SiteCode }
                    }
                }
                'WinRM' {
                    $p = @{ ComputerName = $Server; SessionOption = (New-CimSessionOption -Protocol Wsman); OperationTimeoutSec = 120; ErrorAction = 'Stop' }
                    if ($Credential) { $p.Credential = $Credential }
                    $script:Sms.Cim = New-CimSession @p
                    if (-not $script:Sms.SiteCode) {
                        $loc = @(Get-CimInstance -CimSession $script:Sms.Cim -Namespace 'root\SMS' -ClassName 'SMS_ProviderLocation' -Filter 'ProviderForLocalSite = true' -ErrorAction Stop)
                        if ($loc.Count -gt 0) { $script:Sms.SiteCode = [string]$loc[0].SiteCode }
                    }
                }
                'AdminService' {
                    $script:Sms.Base = "https://$Server/AdminService/wmi/"
                    $sites = Invoke-AdminService 'SMS_Site?$select=SiteCode,ServerName,Version,Type'
                    if (-not $script:Sms.SiteCode) {
                        $short = $Server.Split('.')[0]
                        $pick = @($sites | Where-Object { [string]$_.ServerName -like "$short*" }) | Select-Object -First 1
                        if (-not $pick) { $pick = $sites | Select-Object -First 1 }
                        if ($pick) { $script:Sms.SiteCode = [string]$pick.SiteCode }
                    }
                }
            }
            if (-not $script:Sms.SiteCode) { throw 'Connected, but could not determine the site code. Pass -SiteCode.' }
            $script:Sms.Namespace = 'root\SMS\site_' + $script:Sms.SiteCode
            $site = @(Invoke-SmsQuery ("SELECT SiteCode, Version FROM SMS_Site WHERE SiteCode = '" + (Protect-Wql $script:Sms.SiteCode) + "'"))
            if ($site.Count -gt 0) { $script:Sms.SiteVersion = Get-SmsStr $site[0] 'Version' }
            $script:Sms.Connected = $true
            $script:Sms.Attempts.Add("${m}: connected")
            Write-Host "  ${m}: connected to site $($script:Sms.SiteCode) (version $($script:Sms.SiteVersion))" -ForegroundColor Green
            return
        }
        catch {
            $ex = $_.Exception; if ($ex.InnerException) { $ex = $ex.InnerException }
            $msg = ($ex.Message -replace '\s+', ' ').Trim()
            $script:Sms.Attempts.Add("${m}: $msg")
            Write-Host "  ${m}: $msg" -ForegroundColor Yellow
            if ($script:Sms.Cim) { try { Remove-CimSession $script:Sms.Cim } catch { }; $script:Sms.Cim = $null }
        }
    }
    $script:Sms.Mode = $null
    $resolves = $true
    try { [void][System.Net.Dns]::GetHostAddresses($Server) } catch { $resolves = $false }
    if (-not $resolves) { $ports = "the name '$Server' does not resolve in DNS from this PC" }
    else {
        $ports = (@(@{ P = 135; N = 'DCOM/RPC' }, @{ P = 5985; N = 'WinRM' }, @{ P = 443; N = 'AdminService' }) | ForEach-Object {
                "$($_.P) ($($_.N)) " + $(if (Test-TcpPort $Server $_.P) { 'open' } else { 'blocked' })
            }) -join ', '
    }
    $script:Sms.Error = (($script:Sms.Attempts) -join ' | ') + " || Port check from this PC to ${Server}: $ports"
}

#region SCCM infrastructure health (site servers, SUPs, MPs, DPs) ------------------------

# Every -SiteServer connection; $script:Sms points at the one in use.
$script:SmsList = New-Object System.Collections.Generic.List[object]
$script:Infra = $null

function Select-SmsForHost([string]$HostSiteCode) {
    # Picks the connection that knows the host's site: same site code, then a provider whose
    # hierarchy lists that site (CAS or parent primary), then the first one that connected.
    $ok = @($script:SmsList | Where-Object { $_.Connected })
    if ($HostSiteCode) {
        $m = @($ok | Where-Object { $_.SiteCode -eq $HostSiteCode }) | Select-Object -First 1
        if ($m) { return $m }
        $m = @($ok | Where-Object { @($_.HierarchySites) -contains $HostSiteCode }) | Select-Object -First 1
        if ($m) { return $m }
    }
    if ($ok.Count) { return $ok[0] }
    if ($script:SmsList.Count) { return $script:SmsList[0] }
    return $null
}

function ConvertTo-RawRow($o, [string[]]$Props, [string[]]$DateProps) {
    $h = [ordered]@{}
    foreach ($p in $Props) {
        if ($DateProps -contains $p) { $d = Get-SmsDate $o $p $true; $h[$p] = $(if ($d) { $d.ToString('o', $Inv) } else { $null }); continue }
        $v = Get-SmsProp $o $p
        if ($null -eq $v) { $h[$p] = $null }
        elseif ($v -is [array]) { $h[$p] = @($v | ForEach-Object { [Convert]::ToString($_, $Inv) }) }
        else { $h[$p] = [Convert]::ToString($v, $Inv) }
    }
    return $h
}

function Get-ShortHost([string]$s) {
    # \\SERVER.corp\..., ["Display=\\SUP01\"]MSWNET:..., http://SUP01:8530 or SUP01.corp -> SUP01
    if (-not $s) { return $null }
    $m = [regex]::Match($s, '\\\\([^\\"\]\s]+)')
    if ($m.Success) { $s = $m.Groups[1].Value }
    else { $m = [regex]::Match($s, '^[a-z]+://([^/:]+)', 'IgnoreCase'); if ($m.Success) { $s = $m.Groups[1].Value } }
    return ($s.Split('.')[0]).ToUpperInvariant()
}

# Site server logs use "message $$<Component><MM-dd-yyyy HH:mm:ss.fff+tz><thread=...>"; MP/DP logs use
# the client CMTrace format; WSUS SoftwareDistribution.log is "yyyy-MM-dd HH:mm:ss.fff UTC Level Comp Message".
$SrvLogRegex = New-Object System.Text.RegularExpressions.Regex('(?s)(?<msg>.*?)\$\$<(?<comp>[^>]*)><(?<dt>\d{2}-\d{2}-\d{4} \d{2}:\d{2}:\d{2})(?:\.\d+)?(?<tz>[+-]\d+)?><thread=[^>]*>\r?\n?', 'Compiled')
$SrvCmRegex = New-Object System.Text.RegularExpressions.Regex('<!\[LOG\[(?<msg>[\s\S]*?)\]LOG\]!><time="(?<time>\d{1,2}:\d{2}:\d{2})[^"]*" date="(?<date>\d{1,2}-\d{1,2}-\d{4})" component="(?<comp>[^"]*)"[^>]*?type="(?<type>\d)"', 'Compiled')
$SrvWsusRegex = New-Object System.Text.RegularExpressions.Regex('(?m)^(?<dt>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})\.\d+\s+UTC\s+(?<lvl>\w+)\s+(?<comp>\S+)\s+(?<msg>[^\r\n]*)', 'Compiled')
$SrvErrRegex = '(?i)\b(error|errors|failed|failure|fails|exception|cannot|can''t|unable to|timed out|timeout expired|access is denied|denied)\b|0x8[0-9a-f]{7}'
$SrvBenignRegex = '(?i)\b(no errors?|0 errors?|errors?\s*[:=]\s*0|failed\s*[:=]\s*0|0 failed|without errors?|error\s*=\s*0x0+|no failures?|error code 0\b|completed successfully)\b'

function ConvertFrom-ServerLogText([string]$Text, $Since) {
    # Returns the error (E) and warning (W) entries at or after $Since as objects: Time, Sev, Comp, Msg.
    $out = New-Object System.Collections.Generic.List[object]
    if (-not $Text) { return ,$out }
    $add = {
        param($t, [string]$sev, [string]$comp, [string]$msg)
        if ($sev -ne 'E' -and $sev -ne 'W') { return }
        if ($Since -and $t -and $t -lt $Since) { return }
        $out.Add([pscustomobject]@{ Time = $t; Sev = $sev; Comp = $comp; Msg = ($msg -replace '\s+', ' ').Trim() })
    }
    if ($Text.Contains('<![LOG[')) {
        foreach ($m in $SrvCmRegex.Matches($Text)) {
            $t = $null; try { $t = [datetime]::ParseExact($m.Groups['date'].Value + ' ' + $m.Groups['time'].Value, 'M-d-yyyy H:mm:ss', $Inv) } catch { }
            $sev = switch ($m.Groups['type'].Value) { '3' { 'E' } '2' { 'W' } default { 'I' } }
            & $add $t $sev $m.Groups['comp'].Value $m.Groups['msg'].Value
        }
    }
    elseif ($Text.Contains('$$<')) {
        foreach ($m in $SrvLogRegex.Matches($Text)) {
            $msg = $m.Groups['msg'].Value
            $t = $null; try { $t = [datetime]::ParseExact($m.Groups['dt'].Value, 'MM-dd-yyyy HH:mm:ss', $Inv) } catch { }
            $sm = [regex]::Match($msg, 'STATMSG:.*?\bSEV=(?<s>[EWI])\b')
            if ($sm.Success) { $sev = $sm.Groups['s'].Value }
            else {
                $clean = [regex]::Replace($msg, $SrvBenignRegex, '')
                $sev = $(if ($clean -match $SrvErrRegex) { 'E' } elseif ($msg -match '(?i)\bwarning\b|\bretry(ing)?\b') { 'W' } else { 'I' })
            }
            & $add $t $sev $m.Groups['comp'].Value $msg
        }
    }
    else {
        foreach ($m in $SrvWsusRegex.Matches($Text)) {
            $t = $null; try { $t = [datetime]::SpecifyKind([datetime]::ParseExact($m.Groups['dt'].Value, 'yyyy-MM-dd HH:mm:ss', $Inv), [DateTimeKind]::Utc).ToLocalTime() } catch { }
            $sev = switch -Regex ($m.Groups['lvl'].Value) { '^(Error|Fatal|Critical)$' { 'E' } '^Warning$' { 'W' } default { 'I' } }
            & $add $t $sev $m.Groups['comp'].Value $m.Groups['msg'].Value
        }
    }
    return ,$out
}

function Get-NormalizedMessage([string]$Msg) {
    # Groups the same message with different IDs, counts and times.
    $s = [regex]::Replace($Msg, '\{?[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\}?', '{GUID}')
    $s = [regex]::Replace($s, '\b(TIME|ISTR\d|IPRP\d|IVAL\d|MACHINE|PID|TID|GMTDATE|AVAL\d)=("[^"]*"|\S+)', '')
    $s = [regex]::Replace($s, '\b\d{3,}\b', '#')
    $s = ($s -replace '\s+', ' ').Trim()
    if ($s.Length -gt 220) { $s = $s.Substring(0, 220) + '...' }
    return $s
}

$ServerSignatures = @(
    @{ Id = 'WSUS_DOWN'; Severity = 'Critical'; Title = "SCCM can't reach WSUS on the software update point"
       Match = 'HTTP status 503|\(503\)|Failed to connect to (the )?WSUS|unable to connect to (the )?WSUS|WSUS server .*not (available|responding)|WSUS (service|server) is (stopped|not running)'
       Fix = 'On the SUP: start the IIS application pool WsusPool; raise its Private Memory Limit (0 or at least 8 GB) and Queue Length (2000) so it stops crashing; restart the WSUS Service. While WSUS is down every client scan fails (0x8024401C / 0x80244022 / 0x8024401F).' }
    @{ Id = 'SUP_SYNC'; Severity = 'High'; Title = 'Software update synchronization is failing'
       Match = 'Sync failed|Synchronization failed|STATMSG: ID=6703\b|sync.*did not complete'
       Fix = 'Read the error in wsyncmgr.log on the site server. Check the SUP can reach its upstream (Microsoft Update or the parent site''s SUP) through the proxy set on the SUP role, and that a manual sync works in the WSUS console. Until sync works, new updates never appear for deployment.' }
    @{ Id = 'WSUS_CONFIG'; Severity = 'High'; Title = "WSUS Configuration Manager can't configure WSUS"
       Match = 'Remote configuration failed on WSUS|Failed to set WSUS|WSUS configuration failed|Failed to configure (the )?WSUS|Failed to (get|set) .*(WSUS|update) (server|configuration)'
       Fix = 'See WCM.log and WSUSCtrl.log. The site server computer account must be a local administrator on the SUP, the WSUS administration console must be installed on the site server, and TCP 8530/8531 must be open to the SUP.' }
    @{ Id = 'WSUS_DB'; Severity = 'High'; Title = 'The WSUS database (SUSDB) is timing out'
       Match = 'SqlException|Timeout expired|SUSDB|deadlock(ed)?|Execution Timeout'
       Logs = 'SoftwareDistribution|WCM|WSUSCtrl|wsyncmgr'
       Fix = 'Run WSUS maintenance: re-index SUSDB, decline superseded and expired updates, and run the WSUS cleanup (or enable the WSUS maintenance options in the Software Update Point component properties). An overgrown SUSDB makes scans and syncs time out.' }
    @{ Id = 'SITE_SQL'; Severity = 'Critical'; Title = 'The site has SQL Server errors'
       Match = '\*\*\* \[[0-9A-Z]{5}\]|SQL Server error|Login failed for user|Unable to connect to (the )?SQL|Failed to (connect to|open) .*database|SQL Server .*not (available|responding)'
       Logs = '^(?!SoftwareDistribution)'
       Fix = 'Check the SQL Server service and connectivity from the site server, free space on the SQL data/log drives, and smsdbmon.log / smsexec.log for the failing query.' }
    @{ Id = 'MP'; Severity = 'Critical'; Title = 'A management point is not responding'
       Match = 'MP Control Manager detected|Http test request failed|HttpSendRequestSync failed|STATMSG: ID=5436\b|management point is not responding|MP .*is not responding'
       Fix = 'On the MP: check IIS (Default Web Site, the SMS_MP application and the CCM_Server application pools), mpcontrol.log, and the HTTPS certificate if it uses HTTPS. While the MP is down clients get no policy and can''t report.' }
    @{ Id = 'DISK'; Severity = 'High'; Title = 'A site system is out of disk space'
       Match = 'not enough (disk )?space|insufficient (disk )?space|disk is full|There is not enough space|0x80070070'
       Fix = 'Free space on the affected drive (content library, WsusContent, SUSDB, inboxes, logs).' }
    @{ Id = 'CONTENT'; Severity = 'Medium'; Title = 'Content distribution to distribution points is failing'
       Match = 'Failed to (copy|distribute|add|update|create|process|send)|Cannot (copy|distribute)|Error occurred while|Package .* failed|STATMSG: ID=23(02|48)\b|.'
       Logs = 'distmgr|PkgXferMgr|smsdpprov'
       Fix = 'See distmgr.log / PkgXferMgr.log on the site server and smsdpprov.log on the DP. Redistribute the failing content (Monitoring > Distribution Status), check DP disk space and that the site server account is a local administrator on the DP.' }
    @{ Id = 'REG'; Severity = 'Medium'; Title = 'Client registration errors on a management point'
       Match = '.'; Logs = 'MP_RegistrationManager'
       Fix = 'See MP_RegistrationManager.log: usually certificate/PKI problems, duplicate hardware IDs or clients waiting for approval.' }
    @{ Id = 'POLICY'; Severity = 'Medium'; Title = 'Policy processing errors'
       Match = '.'; Logs = 'policypv|MP_GetPolicy|MP_Policy'
       Fix = 'See policypv.log on the site server and MP_GetPolicy.log on the MP. Large collection or deployment changes can back policy up; clients then don''t receive new deployments.' }
    @{ Id = 'REPL'; Severity = 'High'; Title = 'Database replication errors between sites'
       Match = '.'; Logs = 'rcmctrl'
       Fix = 'Check Monitoring > Database Replication and rcmctrl.log; verify the SQL Service Broker port (4022) between the site database servers and that the link is not degraded.' }
    @{ Id = 'ACCESS'; Severity = 'Medium'; Title = 'Access denied between site systems'
       Match = 'Access is denied|0x80070005'
       Fix = 'The site server computer account needs local administrator rights on remote site systems (SUP, DP, MP) and access to the content shares.' }
    @{ Id = 'CERT'; Severity = 'High'; Title = 'Certificate errors on a site system'
       Match = 'certificate.*(expired|not valid|invalid|revoked|failed|untrusted)|\bCRL\b|SSL|TLS.*fail|0x800B01'
       Fix = 'Check the IIS / WSUS / MP certificates on the listed server: expiry, subject name, and that the chain and CRL are reachable.' }
)

function Get-ServerSignatureHits($Entries, [string]$LogName) {
    # Returns one hit per signature: Id, Count, Last, Sample.
    $hits = @{}
    foreach ($e in $Entries) {
        if ($e.Sev -ne 'E') { continue }
        foreach ($sig in $ServerSignatures) {
            if ($sig.Logs -and $LogName -notmatch $sig.Logs) { continue }
            if ($e.Msg -notmatch $sig.Match) { continue }
            if (-not $hits.ContainsKey($sig.Id)) { $hits[$sig.Id] = [pscustomobject]@{ Id = $sig.Id; Count = 0; Last = $null; Sample = $null } }
            $h = $hits[$sig.Id]; $h.Count++
            if (-not $h.Last -or ($e.Time -and $e.Time -ge $h.Last)) { $h.Last = $e.Time; $h.Sample = $e.Msg }
            break   # first (most specific) signature wins
        }
    }
    return @($hits.Values)
}

function Read-ServerLogTail([string]$Path, [int]$MaxBytes = 4194304) {
    $fs = [System.IO.File]::Open($Path, 'Open', 'Read', 'ReadWrite, Delete')
    try {
        $start = [math]::Max([long]0, $fs.Length - $MaxBytes)
        $fs.Position = $start
        $sr = New-Object System.IO.StreamReader($fs, [System.Text.Encoding]::Default, $true)
        $t = $sr.ReadToEnd()
        if ($start -gt 0) { $nl = $t.IndexOf("`n"); if ($nl -ge 0) { $t = $t.Substring($nl + 1) } }
        return $t
    }
    finally { $fs.Dispose() }
}

# Logs to read per role. {SC} is the site code. The first folder where a log exists is used.
$ServerLogPlan = @(
    @{ Role = 'SMS Site Server'; Dirs = @('\\{S}\SMS_{SC}\Logs', '\\{S}\c$\Program Files\Microsoft Configuration Manager\Logs', '\\{S}\d$\Program Files\Microsoft Configuration Manager\Logs', '\\{S}\e$\Program Files\Microsoft Configuration Manager\Logs')
       Logs = @('wsyncmgr.log', 'WCM.log', 'WSUSCtrl.log', 'distmgr.log', 'PkgXferMgr.log', 'policypv.log', 'hman.log', 'sitecomp.log', 'smsdbmon.log', 'rcmctrl.log', 'smsexec.log') }
    @{ Role = 'SMS Software Update Point'; Dirs = @('\\{S}\c$\SMS\Logs', '\\{S}\d$\SMS\Logs', '\\{S}\e$\SMS\Logs', '\\{S}\SMS_{SC}\Logs', '\\{S}\c$\Program Files\Microsoft Configuration Manager\Logs')
       Logs = @('WSUSCtrl.log', 'SUPSetup.log') }
    @{ Role = 'SMS Software Update Point'; Dirs = @('\\{S}\c$\Program Files\Update Services\LogFiles', '\\{S}\d$\Program Files\Update Services\LogFiles', '\\{S}\e$\Program Files\Update Services\LogFiles')
       Logs = @('SoftwareDistribution.log') }
    @{ Role = 'SMS Management Point'; Dirs = @('\\{S}\c$\Program Files\SMS_CCM\Logs', '\\{S}\c$\SMS_CCM\Logs', '\\{S}\d$\SMS_CCM\Logs', '\\{S}\e$\SMS_CCM\Logs')
       Logs = @('mpcontrol.log', 'MP_Location.log', 'MP_GetPolicy.log', 'MP_RegistrationManager.log') }
    @{ Role = 'SMS Distribution Point'; Dirs = @('\\{S}\SMS_DP$\sms\logs', '\\{S}\c$\SMS_DP$\sms\logs', '\\{S}\d$\SMS_DP$\sms\logs', '\\{S}\e$\SMS_DP$\sms\logs')
       Logs = @('smsdpprov.log') }
)

function Get-SiteHealthRaw([int]$Days, [bool]$ReadLogs) {
    # Everything read from the SMS Providers and the server logs, as plain data (same shape the CI test feeds in).
    $raw = [ordered]@{
        Generated = (Get-Date).ToString('o', $Inv); Days = $Days
        Connections = (New-Object System.Collections.ArrayList); Sites = (New-Object System.Collections.ArrayList); Roles = (New-Object System.Collections.ArrayList)
        Components = (New-Object System.Collections.ArrayList); SiteSystems = (New-Object System.Collections.ArrayList); SupSync = (New-Object System.Collections.ArrayList)
        DpContent = (New-Object System.Collections.ArrayList); StatusMessages = (New-Object System.Collections.ArrayList); Logs = (New-Object System.Collections.ArrayList)
        Errors = (New-Object System.Collections.ArrayList)
    }
    $seen = New-Object 'System.Collections.Generic.HashSet[string]'
    $since = (Get-Date).AddDays(-$Days)
    foreach ($conn in $script:SmsList) {
        [void]$raw.Connections.Add([ordered]@{ Server = $conn.Server; Mode = $conn.Mode; Connected = $conn.Connected; SiteCode = $conn.SiteCode; Error = $conn.Error })
        if (-not $conn.Connected) { continue }
        $script:Sms = $conn
        $pull = {
            param([string]$Bucket, [string]$Wql, [string[]]$Props, [string[]]$Dates)
            try {
                foreach ($o in (Invoke-SmsQuery $Wql)) {
                    $row = ConvertTo-RawRow $o $Props $Dates
                    $key = $Bucket + '|' + (@($row.Values | ForEach-Object { [string]$_ }) -join '|')
                    if ($seen.Add($key)) { [void]$raw[$Bucket].Add($row) }
                }
            }
            catch { [void]$raw.Errors.Add("$($conn.Server) ${Bucket}: " + (($_.Exception.Message -replace '\s+', ' ').Trim())) }
        }
        Write-Host "  $($conn.Server): sites, roles, component and site system status, SUP sync, DP content..."
        & $pull 'Sites' 'SELECT * FROM SMS_Site' @('SiteCode', 'SiteName', 'ServerName', 'Type', 'Version', 'BuildNumber', 'Status', 'ReportingSiteCode') @()
        $conn.HierarchySites = @($raw.Sites | ForEach-Object { $_.SiteCode })
        & $pull 'Roles' 'SELECT RoleName, ServerName, SiteCode FROM SMS_SystemResourceList' @('RoleName', 'ServerName', 'SiteCode') @()
        & $pull 'Components' "SELECT * FROM SMS_ComponentSummarizer WHERE TallyInterval = '0001128000100008'" @('SiteCode', 'MachineName', 'ComponentName', 'Status', 'State', 'Errors', 'Warnings', 'Infos') @()
        & $pull 'SiteSystems' 'SELECT * FROM SMS_SiteSystemSummarizer' @('SiteCode', 'SiteSystem', 'Role', 'Status', 'BytesTotal', 'BytesFree', 'PercentFree') @()
        & $pull 'SupSync' 'SELECT * FROM SMS_SUPSyncStatus' @('SiteCode', 'WSUSServerName', 'WSUSSourceServer', 'SyncCatalogVersion', 'LastSuccessfulSyncTime', 'LastSyncState', 'LastSyncStateTime', 'LastSyncErrorCode', 'ReplicationLinkStatus') @('LastSuccessfulSyncTime', 'LastSyncStateTime')
        & $pull 'DpContent' 'SELECT PackageID, ServerNALPath, SiteCode, State FROM SMS_PackageStatusDistPointsSummarizer WHERE State <> 0' @('PackageID', 'ServerNALPath', 'SiteCode', 'State') @()
        if ($conn.Mode -ne 'AdminService') {
            # Error status messages in the window, grouped; text comes from the insertion strings.
            Write-Host "  $($conn.Server): error status messages (last $Days days)..."
            try {
                $wmiSince = $since.ToUniversalTime().ToString('yyyyMMddHHmmss', $Inv) + '.000000+000'
                $groups = @{}
                foreach ($o in (Invoke-SmsQuery "SELECT RecordID, MessageID, Component, MachineName, SiteCode, Time FROM SMS_StatusMessage WHERE Severity = -1073741824 AND Time >= '$wmiSince'")) {
                    $k = (Get-SmsStr $o 'SiteCode') + '|' + (Get-SmsStr $o 'MachineName') + '|' + (Get-SmsStr $o 'Component') + '|' + (Get-SmsStr $o 'MessageID')
                    $t = Get-SmsDate $o 'Time' $true
                    if (-not $groups.ContainsKey($k)) { $groups[$k] = [ordered]@{ SiteCode = (Get-SmsStr $o 'SiteCode'); MachineName = (Get-SmsStr $o 'MachineName'); Component = (Get-SmsStr $o 'Component'); MessageID = (Get-SmsStr $o 'MessageID'); Count = 0; First = $t; Last = $t; RecordID = (Get-SmsStr $o 'RecordID'); Strings = @() } }
                    $g = $groups[$k]; $g.Count++
                    if ($t -and (-not $g.First -or $t -lt $g.First)) { $g.First = $t }
                    if ($t -and (-not $g.Last -or $t -gt $g.Last)) { $g.Last = $t; $g.RecordID = (Get-SmsStr $o 'RecordID') }
                }
                foreach ($g in (@($groups.Values) | Sort-Object { $_.Count } -Descending | Select-Object -First 60)) {
                    try { $g.Strings = @(Invoke-SmsQuery "SELECT InsStrIndex, InsStrValue FROM SMS_StatMsgInsStrings WHERE RecordID = $($g.RecordID)" | Sort-Object { [int](Get-SmsStr $_ 'InsStrIndex') } | ForEach-Object { Get-SmsStr $_ 'InsStrValue' } | Where-Object { $_ }) } catch { }
                    $g.First = $(if ($g.First) { $g.First.ToString('o', $Inv) } else { $null }); $g.Last = $(if ($g.Last) { $g.Last.ToString('o', $Inv) } else { $null })
                    $key = 'StatusMessages|' + $g.SiteCode + '|' + $g.MachineName + '|' + $g.Component + '|' + $g.MessageID
                    if ($seen.Add($key)) { [void]$raw.StatusMessages.Add($g) }
                }
            }
            catch { [void]$raw.Errors.Add("$($conn.Server) StatusMessages: " + (($_.Exception.Message -replace '\s+', ' ').Trim())) }
        }
        else { [void]$raw.Errors.Add("$($conn.Server): error status messages are only read over DCOM or WinRM (component status and the server logs cover the same components).") }
    }

    if ($ReadLogs) {
        $servers = [ordered]@{}
        foreach ($r in $raw.Roles) {
            $n = [string]$r.ServerName; if (-not $n) { continue }
            if (-not $servers.Contains($n)) { $servers[$n] = @{ Roles = (New-Object System.Collections.Generic.List[string]); Sites = (New-Object System.Collections.Generic.List[string]) } }
            if (-not $servers[$n].Roles.Contains([string]$r.RoleName)) { $servers[$n].Roles.Add([string]$r.RoleName) }
            if ($r.SiteCode -and -not $servers[$n].Sites.Contains([string]$r.SiteCode)) { $servers[$n].Sites.Add([string]$r.SiteCode) }
        }
        foreach ($srv in $servers.Keys) {
            $info = $servers[$srv]
            $plans = @($ServerLogPlan | Where-Object { $info.Roles.Contains($_.Role) })
            if ($plans.Count -eq 0) { continue }
            Write-Host "  ${srv}: reading logs ($((@($plans | ForEach-Object { $_.Logs }) | Select-Object -Unique) -join ', '))..."
            if (-not (Test-TcpPort $srv 445 3000)) {
                [void]$raw.Logs.Add([ordered]@{ Server = $srv; Roles = @($info.Roles); Log = '(all)'; Path = "\\$srv"; Error = 'SMB (TCP 445) not reachable from this PC'; Entries = @() }); continue
            }
            $done = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
            foreach ($plan in $plans) {
                $dirs = New-Object System.Collections.Generic.List[string]
                foreach ($d in $plan.Dirs) {
                    if ($d.Contains('{SC}')) { foreach ($sc in $info.Sites) { $dirs.Add($d.Replace('{S}', $srv).Replace('{SC}', $sc)) } }
                    else { $dirs.Add($d.Replace('{S}', $srv)) }
                }
                foreach ($log in $plan.Logs) {
                    if (-not $done.Add($log)) { continue }
                    $path = $null
                    foreach ($d in $dirs) { $cand = Join-Path $d $log; if (Test-Path -LiteralPath $cand -PathType Leaf -ErrorAction SilentlyContinue) { $path = $cand; break } }
                    if (-not $path) { [void]$raw.Logs.Add([ordered]@{ Server = $srv; Roles = @($info.Roles); Log = $log; Path = $null; Error = 'not found (or no access) in: ' + ($dirs -join '; '); Entries = @() }); continue }
                    try {
                        $entries = ConvertFrom-ServerLogText (Read-ServerLogTail $path) $since
                        [void]$raw.Logs.Add([ordered]@{ Server = $srv; Roles = @($info.Roles); Log = $log; Path = $path; Error = $null
                                Entries = @($entries | Select-Object -Last 3000 | ForEach-Object { [ordered]@{ Time = $(if ($_.Time) { $_.Time.ToString('o', $Inv) } else { $null }); Sev = $_.Sev; Comp = $_.Comp; Msg = (Short $_.Msg 600) } }) })
                    }
                    catch { [void]$raw.Logs.Add([ordered]@{ Server = $srv; Roles = @($info.Roles); Log = $log; Path = $path; Error = (($_.Exception.Message -replace '\s+', ' ').Trim()); Entries = @() }) }
                }
            }
        }
    }
    return $raw
}

$SiteTypeNames = @{ '1' = 'Secondary'; '2' = 'Primary'; '4' = 'Central administration site' }
$SiteStatusNames = @{ '1' = 'Active'; '2' = 'Pending'; '3' = 'Failed'; '4' = 'Deleted'; '5' = 'Upgrading' }
$DpStateNames = @{ '1' = 'Install pending'; '2' = 'Install retrying'; '3' = 'Install failed'; '4' = 'Removal pending'; '5' = 'Removal retrying'; '6' = 'Removal failed'; '7' = 'Content updating'; '8' = 'Content monitoring' }
$StatusMessageNames = @{ '6703' = 'WSUS synchronization failed'; '5436' = 'Management point not responding to HTTP requests' }

function Invoke-SiteHealthAnalysis($Raw) {
    $I = [pscustomobject]@{
        Generated = (ConvertTo-DateValue (js $Raw 'Generated')); Days = (ji $Raw 'Days')
        Findings = (New-Object System.Collections.ArrayList); Connections = @(jae $Raw 'Connections'); Sites = @(jae $Raw 'Sites'); Servers = [ordered]@{}
        Components = (New-Object System.Collections.ArrayList); SiteSystems = (New-Object System.Collections.ArrayList); SupSync = (New-Object System.Collections.ArrayList)
        DpContent = (New-Object System.Collections.ArrayList); StatusMessages = @(jae $Raw 'StatusMessages'); LogGroups = (New-Object System.Collections.ArrayList)
        LogSources = (New-Object System.Collections.ArrayList); QueryErrors = @(jae $Raw 'Errors')
    }
    $now = Get-Date
    $addF = {
        param([string]$Sev, [string]$Site, [string]$Server, [string]$Title, [string]$Detail, [string]$Fix, [string]$Id)
        [void]$I.Findings.Add([pscustomobject]@{ Severity = $Sev; SiteCode = $Site; Server = (Get-ShortHost $Server); ServerName = $Server; Title = $Title; Detail = $Detail; Fix = $Fix; Id = $Id })
    }
    foreach ($r in (ja $Raw 'Roles')) {
        $n = js $r 'ServerName'; if (-not $n) { continue }
        if (-not $I.Servers.Contains($n)) { $I.Servers[$n] = [pscustomobject]@{ Name = $n; Roles = (New-Object System.Collections.Generic.List[string]); Sites = (New-Object System.Collections.Generic.List[string]) } }
        $role = (js $r 'RoleName') -replace '^SMS ', ''
        if (-not $I.Servers[$n].Roles.Contains($role)) { $I.Servers[$n].Roles.Add($role) }
        $sc = js $r 'SiteCode'; if ($sc -and -not $I.Servers[$n].Sites.Contains($sc)) { $I.Servers[$n].Sites.Add($sc) }
    }
    foreach ($c in $I.Connections) {
        if (-not (jb $c 'Connected')) { & $addF 'High' (js $c 'SiteCode') (js $c 'Server') "Could not query the SMS Provider $(js $c 'Server')" (js $c 'Error') 'Run the analyzer where the SCCM console works, or open DCOM (135 + RPC), WinRM (5985) or the AdminService (443) to that server.' 'CONN' }
    }
    foreach ($s in $I.Sites) {
        $st = js $s 'Status'
        if ($st -and $st -ne '1') { & $addF $(if ($st -eq '3') { 'Critical' } else { 'Medium' }) (js $s 'SiteCode') (js $s 'ServerName') "Site $(js $s 'SiteCode') status is $($SiteStatusNames[$st])" "Site server $(js $s 'ServerName'), version $(js $s 'Version')." 'Check Administration > Site Configuration > Sites and Monitoring > Site Status.' 'SITE' }
    }
    foreach ($c in (ja $Raw 'Components')) {
        $st = js $c 'Status'
        if ($st -ne '1' -and $st -ne '2') { continue }
        [void]$I.Components.Add($c)
        if ($st -eq '2') {
            & $addF 'High' (js $c 'SiteCode') (js $c 'MachineName') "Component $(js $c 'ComponentName') on $(Get-ShortHost (js $c 'MachineName')) is Critical" "$(js $c 'Errors') error(s), $(js $c 'Warnings') warning(s) since midnight (Monitoring > Component Status)." 'Right-click the component in Monitoring > System Status > Component Status > Show Messages > Errors, and see its log on that server.' "COMP:$(js $c 'ComponentName')"
        }
    }
    foreach ($s in (ja $Raw 'SiteSystems')) {
        $st = js $s 'Status'
        $srv = Get-ShortHost (js $s 'SiteSystem')
        $row = [pscustomobject]@{ SiteCode = (js $s 'SiteCode'); Server = $srv; Role = ((js $s 'Role') -replace '^SMS ', ''); Status = $st; PercentFree = (js $s 'PercentFree'); FreeGB = $(if (jd $s 'BytesFree') { [math]::Round((jd $s 'BytesFree') / 1MB, 1) } else { $null }) }
        if ($st -eq '1' -or $st -eq '2') {
            [void]$I.SiteSystems.Add($row)
            & $addF $(if ($st -eq '2') { 'High' } else { 'Medium' }) $row.SiteCode $srv "Site system role $($row.Role) on $srv is $(if ($st -eq '2') { 'Critical' } else { 'Warning' })" ("Site System Status reports a problem" + $(if ($row.PercentFree) { "; storage $($row.PercentFree)% free" + $(if ($row.FreeGB) { " ($($row.FreeGB) GB)" } else { '' }) } else { '' }) + '.') 'Usually low disk space or the role not responding: check the server, its disk space and the role''s log.' 'SITESYS'
        }
    }
    foreach ($s in (ja $Raw 'SupSync')) {
        $last = ConvertTo-DateValue (js $s 'LastSuccessfulSyncTime')
        $err = js $s 'LastSyncErrorCode'
        $errText = Get-ErrorText $err
        $age = $(if ($last) { [math]::Round(($now - $last).TotalDays, 1) } else { $null })
        $row = [pscustomobject]@{ SiteCode = (js $s 'SiteCode'); Server = (js $s 'WSUSServerName'); Upstream = (js $s 'WSUSSourceServer'); LastSuccess = $last; AgeDays = $age
                                  State = (js $s 'LastSyncState'); StateTime = (ConvertTo-DateValue (js $s 'LastSyncStateTime')); Error = $errText; Catalog = (js $s 'SyncCatalogVersion') }
        [void]$I.SupSync.Add($row)
        if ($errText -or ($null -ne $age -and $age -gt 2) -or -not $last) {
            $d = $(if ($last) { "Last successful sync $(Fmt $last) ($age days ago)." } else { 'No successful sync recorded.' }) + $(if ($errText) { " Last error: $errText." } else { '' }) + $(if ($row.Upstream) { " Upstream: $($row.Upstream)." } else { '' })
            & $addF 'High' $row.SiteCode $row.Server "Software update sync on $(Get-ShortHost $row.Server) (site $($row.SiteCode)) is failing or stale" $d ($ServerSignatures | Where-Object { $_.Id -eq 'SUP_SYNC' }).Fix 'SUP_SYNC'
        }
    }
    $dpGroups = @{}
    foreach ($p in (ja $Raw 'DpContent')) {
        $srv = Get-ShortHost (js $p 'ServerNALPath'); $st = js $p 'State'
        $k = "$srv|$st"
        if (-not $dpGroups.ContainsKey($k)) { $dpGroups[$k] = [pscustomobject]@{ Server = $srv; SiteCode = (js $p 'SiteCode'); State = $st; StateName = $DpStateNames[$st]; Count = 0; Packages = (New-Object System.Collections.Generic.List[string]) } }
        $g = $dpGroups[$k]; $g.Count++; if ($g.Packages.Count -lt 15) { $g.Packages.Add((js $p 'PackageID')) }
    }
    foreach ($g in ($dpGroups.Values | Sort-Object Server, State)) {
        [void]$I.DpContent.Add($g)
        if ($g.State -eq '3' -or $g.State -eq '6') { & $addF 'High' $g.SiteCode $g.Server "$(Plural $g.Count 'package') failed to distribute to $($g.Server)" ("$($g.StateName): " + ($g.Packages -join ', ') + $(if ($g.Count -gt $g.Packages.Count) { ', ...' } else { '' })) ($ServerSignatures | Where-Object { $_.Id -eq 'CONTENT' }).Fix 'CONTENT' }
        elseif ($g.State -eq '2' -or $g.State -eq '5') { & $addF 'Medium' $g.SiteCode $g.Server "$(Plural $g.Count 'package') retrying distribution to $($g.Server)" ($g.Packages -join ', ') ($ServerSignatures | Where-Object { $_.Id -eq 'CONTENT' }).Fix 'CONTENT' }
    }
    foreach ($m in $I.StatusMessages) {
        $id = js $m 'MessageID'
        if ($id -eq '6703') { & $addF 'High' (js $m 'SiteCode') (js $m 'MachineName') "WSUS synchronization failed $(Plural (ji $m 'Count') 'time') on $(Get-ShortHost (js $m 'MachineName'))" ("Status message 6703, last $(Fmt (ConvertTo-DateValue (js $m 'Last'))). " + (@(jae $m 'Strings') -join ' | ')) ($ServerSignatures | Where-Object { $_.Id -eq 'SUP_SYNC' }).Fix 'SUP_SYNC' }
        elseif ($id -eq '5436') { & $addF 'Critical' (js $m 'SiteCode') (js $m 'MachineName') "Management point $(Get-ShortHost (js $m 'MachineName')) is not responding to HTTP requests" ("Status message 5436 x$(ji $m 'Count'), last $(Fmt (ConvertTo-DateValue (js $m 'Last'))). " + (@(jae $m 'Strings') -join ' | ')) ($ServerSignatures | Where-Object { $_.Id -eq 'MP' }).Fix 'MP' }
    }
    $since = $(if ($I.Generated) { $I.Generated.AddDays(-[math]::Max(1, [int]$I.Days)) } else { $now.AddDays(-7) })
    foreach ($l in (ja $Raw 'Logs')) {
        $srv = js $l 'Server'; $log = js $l 'Log'
        $src = [pscustomobject]@{ Server = $srv; Log = $log; Path = (js $l 'Path'); Error = (js $l 'Error'); Errors = 0; Warnings = 0 }
        [void]$I.LogSources.Add($src)
        if ($src.Error) { continue }
        $entries = New-Object System.Collections.Generic.List[object]
        $text = js $l 'Text'   # CI test data passes raw log text instead of parsed entries
        if ($text) { foreach ($e in (ConvertFrom-ServerLogText $text $since)) { $entries.Add($e) } }
        foreach ($e in (ja $l 'Entries')) { $entries.Add([pscustomobject]@{ Time = (ConvertTo-DateValue (js $e 'Time')); Sev = (js $e 'Sev'); Comp = (js $e 'Comp'); Msg = (js $e 'Msg') }) }
        $src.Errors = @($entries | Where-Object { $_.Sev -eq 'E' }).Count
        $src.Warnings = @($entries | Where-Object { $_.Sev -eq 'W' }).Count
        $groups = @{}
        foreach ($e in ($entries | Where-Object { $_.Sev -eq 'E' })) {
            $k = Get-NormalizedMessage $e.Msg
            if (-not $groups.ContainsKey($k)) { $groups[$k] = [pscustomobject]@{ Server = $srv; Log = $log; Message = $k; Count = 0; First = $e.Time; Last = $e.Time; Sample = $e.Msg } }
            $g = $groups[$k]; $g.Count++
            if ($e.Time -and (-not $g.First -or $e.Time -lt $g.First)) { $g.First = $e.Time }
            if ($e.Time -and (-not $g.Last -or $e.Time -ge $g.Last)) { $g.Last = $e.Time; $g.Sample = $e.Msg }
        }
        foreach ($g in (@($groups.Values) | Sort-Object Count -Descending | Select-Object -First 12)) { [void]$I.LogGroups.Add($g) }
        $sites = @(); if ($I.Servers.Contains($srv)) { $sites = @($I.Servers[$srv].Sites) }
        foreach ($h in (Get-ServerSignatureHits $entries $log)) {
            $sig = $ServerSignatures | Where-Object { $_.Id -eq $h.Id }
            & $addF $sig.Severity ($sites -join ',') $srv "$($sig.Title): $(Get-ShortHost $srv)" ("$(Plural $h.Count 'error') in $log in the last $($I.Days) days, last $(Fmt $h.Last): $(Short $h.Sample 300)") $sig.Fix $h.Id
        }
    }
    # The same problem seen twice on one server (status message + log, or two logs): keep the worst
    # and add the other evidence to it.
    $keep = [ordered]@{}
    foreach ($f in $I.Findings) {
        $k = $(if ($f.Id -match '^(COMP:|SITESYS|CONTENT|SITE$|CONN)') { "$($f.Server)|$($f.Id)|$($f.Title)" } else { "$($f.Server)|$($f.Id)" })
        if (-not $keep.Contains($k)) { $keep[$k] = $f; continue }
        $old = $keep[$k]
        if ((Get-SevRank $f.Severity) -lt (Get-SevRank $old.Severity)) { $f.Detail = "$($f.Detail) Also: $($old.Title)."; $keep[$k] = $f }
        else { $old.Detail = "$($old.Detail) Also: $($f.Title)." }
    }
    $sorted = @($keep.Values | Sort-Object @{ Expression = { Get-SevRank $_.Severity } }, SiteCode, Server)
    $I.Findings.Clear(); foreach ($f in $sorted) { [void]$I.Findings.Add($f) }
    return $I
}

function Invoke-AnalyzeSiteInfra {
    # Adds the SCCM server problems that affect THIS host (its site, its SUP, its MP) as host findings.
    $Inf = $script:Infra
    if (-not $Inf) { return }
    $C = $script:C
    $hostSite = js $C 'Sccm.SiteCode'
    $sup = Get-ShortHost $(if (js $C 'Sccm.UpdateSource.ContentLocation') { js $C 'Sccm.UpdateSource.ContentLocation' } elseif (js $C 'Sccm.WsusUrlFromLog') { js $C 'Sccm.WsusUrlFromLog' } else { js $C 'WindowsUpdate.Policy.WUServer' })
    $mp = Get-ShortHost (js $C 'Sccm.ManagementPoint')
    $siteWide = @('SUP_SYNC', 'SITE_SQL', 'REPL', 'SITE', 'POLICY')
    $n = 0
    foreach ($f in $Inf.Findings) {
        if (@('Critical', 'High') -notcontains $f.Severity) { continue }
        $sites = @(([string]$f.SiteCode).Split(',') | Where-Object { $_ })
        $relevant = ($f.Server -and ($f.Server -eq $sup -or $f.Server -eq $mp)) -or
                    ($hostSite -and ($sites -contains $hostSite) -and ($siteWide -contains $f.Id -or $f.Id -match '^COMP:SMS_(WSUS|MP_|POLICY|DATABASE|STATE_SYSTEM|SITE_COMPONENT)' -or $f.Id -eq 'WSUS_DOWN' -or $f.Id -eq 'WSUS_DB'))
        if (-not $relevant) { continue }
        $why = $(if ($f.Server -and $f.Server -eq $sup) { "its software update point $sup" } elseif ($f.Server -and $f.Server -eq $mp) { "its management point $mp" } else { "its site $hostSite" })
        Add-Finding $f.Severity 'SCCM servers' "On the SCCM servers: $($f.Title)" ("Affects this device through ${why}. " + $f.Detail) $f.Fix
        $n++
    }
    if ($n -eq 0 -and $Inf.Findings.Count -gt 0) { Add-Note "SCCM server checks found $(Plural $Inf.Findings.Count 'problem'), none of them on this device's site ($hostSite), SUP ($sup) or MP ($mp). See SccmInfrastructure.html." }
}

#endregion

function ConvertTo-ServerUpdate($u, $Deployed) {
    $id = [uint32](Get-SmsProp $u 'CI_ID')
    return [pscustomobject]@{
        CiId = $id; Article = (Get-SmsStr $u 'ArticleID'); Title = (Get-SmsStr $u 'LocalizedDisplayName')
        IsDeployed = ((Get-SmsStr $u 'IsDeployed') -eq 'True'); IsSuperseded = ((Get-SmsStr $u 'IsSuperseded') -eq 'True')
        IsExpired = ((Get-SmsStr $u 'IsExpired') -eq 'True'); DatePosted = (Get-SmsDate $u 'DatePosted' $true)
        DeployedToDevice = $Deployed.ContainsKey($id); LastError = $null; LastCheck = $null
    }
}

function Get-SmsDeviceView([string]$Name, [string]$CuPattern, [string]$LatestKb) {
    $v = @{
        Error = $null; Records = (New-Object System.Collections.Generic.List[object]); ResourceId = 0; SmsGuid = $null; Combined = $null
        Collections = (New-Object System.Collections.Generic.List[object]); Deployments = (New-Object System.Collections.Generic.List[object])
        MaintenanceWindows = (New-Object System.Collections.Generic.List[object]); DeployedCIs = @{}; ComplianceRows = 0; InstalledCount = 0
        LastStatusCheck = $null; Required = (New-Object System.Collections.Generic.List[object]); CuSearchPattern = $CuPattern
        LatestCuInCatalog = $null; LatestMicrosoftKbInCatalog = $null
    }
    $cols = @('ResourceId', 'Name', 'SMSUniqueIdentifier', 'Client', 'ClientVersion', 'Active', 'Obsolete', 'Decommissioned', 'OperatingSystemNameandVersion', 'LastLogonTimestamp', 'CreationDate')
    try {
        $recs = @(Invoke-SmsQuery ("SELECT * FROM SMS_R_System WHERE Name = '" + (Protect-Wql $Name) + "'"))
        foreach ($r in $recs) {
            $build = Get-SmsStr $r 'BuildExt'; if (-not $build) { $build = Get-SmsStr $r 'Build' }
            $v.Records.Add([ordered]@{
                    ResourceId = (Get-SmsStr $r 'ResourceId'); SMSUniqueIdentifier = (Get-SmsStr $r 'SMSUniqueIdentifier'); Client = (Get-SmsStr $r 'Client')
                    ClientVersion = (Get-SmsStr $r 'ClientVersion'); Active = (Get-SmsStr $r 'Active'); Obsolete = (Get-SmsStr $r 'Obsolete')
                    Decommissioned = (Get-SmsStr $r 'Decommissioned'); OS = (Get-SmsStr $r 'OperatingSystemNameandVersion'); Build = $build
                    LastLogon = (Fmt (Get-SmsDate $r 'LastLogonTimestamp' $true)); CreationDate = (Fmt (Get-SmsDate $r 'CreationDate' $true))
                })
        }
        $primary = $recs | Sort-Object @{ Expression = { if ((Get-SmsStr $_ 'Client') -eq '1') { 1 } else { 0 } }; Descending = $true },
                                       @{ Expression = { if ((Get-SmsStr $_ 'Obsolete') -eq '1') { 0 } else { 1 } }; Descending = $true },
                                       @{ Expression = { [long](Get-SmsStr $_ 'ResourceId') }; Descending = $true } | Select-Object -First 1
        if (-not $primary) { return $v }
        $v.ResourceId = [long](Get-SmsStr $primary 'ResourceId')
        $v.SmsGuid = Get-SmsStr $primary 'SMSUniqueIdentifier'
        $rid = $v.ResourceId

        $cdr = @(Invoke-SmsQuery "SELECT * FROM SMS_CombinedDeviceResources WHERE ResourceID = $rid") | Select-Object -First 1
        if ($cdr) {
            $v.Combined = [ordered]@{}
            foreach ($pn in @('ClientActiveStatus', 'ClientVersion', 'IsActive', 'IsObsolete', 'IsBlocked', 'IsApproved', 'IsClient', 'LastActiveTime',
                    'LastPolicyRequest', 'LastDDR', 'LastHardwareScan', 'LastSoftwareScan', 'LastMPServerName', 'LastClientCheckTime', 'ClientCheckPass',
                    'CNIsOnline', 'CNLastOnlineTime', 'CoManaged', 'SiteCode', 'DeviceOS', 'DeviceOSBuild')) {
                $raw = Get-SmsProp $cdr $pn
                $val = $null
                if ($raw -is [datetime]) { $val = Fmt $raw }
                elseif ($null -ne $raw) {
                    $val = [Convert]::ToString($raw, $Inv)
                    if ($val -match '^\d{14}\.') { $val = Fmt (ConvertFrom-WmiDate $val $true) }
                    elseif ($pn -match '^Last.*(Time|Request|Scan|DDR)$' -or $pn -eq 'CNLastOnlineTime') { $dd = ConvertTo-DateValue $val; if ($dd) { $val = Fmt $dd } }
                }
                $v.Combined[$pn] = $val
            }
        }

        $colIds = @(Invoke-SmsQuery "SELECT CollectionID FROM SMS_FullCollectionMembership WHERE ResourceID = $rid" |
                ForEach-Object { Get-SmsStr $_ 'CollectionID' } | Where-Object { $_ } | Select-Object -Unique)
        $names = @{}
        foreach ($batch in (Split-Batch $colIds 20)) {
            $filter = (@($batch | ForEach-Object { "CollectionID = '" + (Protect-Wql $_) + "'" }) -join ' OR ')
            foreach ($cRow in (Invoke-SmsQuery "SELECT CollectionID, Name FROM SMS_Collection WHERE $filter")) { $names[(Get-SmsStr $cRow 'CollectionID')] = Get-SmsStr $cRow 'Name' }
        }
        foreach ($id in $colIds) { $n = $names[$id]; if (-not $n) { $n = $id }; $v.Collections.Add([pscustomobject]@{ Id = $id; Name = $n }) }

        foreach ($batch in (Split-Batch $colIds 20)) {
            $filter = (@($batch | ForEach-Object { "TargetCollectionID = '" + (Protect-Wql $_) + "'" }) -join ' OR ')
            foreach ($a in (Invoke-SmsQuery "SELECT * FROM SMS_UpdatesAssignment WHERE $filter")) {
                $a = Get-SmsFull $a 'SMS_UpdatesAssignment' 'AssignmentID'
                $count = 0
                foreach ($x in (Get-SmsProp $a 'AssignedCIs')) { if ($null -ne $x) { $v.DeployedCIs[[uint32]$x] = $true; $count++ } }
                $gmt = ((Get-SmsStr $a 'UseGMTTimes') -eq 'True')
                $deadline = Fmt (Get-SmsDate $a 'EnforcementDeadline' $gmt)
                $col = Get-SmsStr $a 'TargetCollectionID'
                $colText = $col; if ($col -and $names.ContainsKey($col)) { $colText = "$($names[$col]) ($col)" }
                $v.Deployments.Add([ordered]@{
                        Name = (Get-SmsStr $a 'AssignmentName'); Collection = $colText; Purpose = $(if ($deadline) { 'Required' } else { 'Available' })
                        Enabled = (Get-SmsStr $a 'Enabled'); Start = (Fmt (Get-SmsDate $a 'StartTime' $gmt)); Deadline = $deadline; Updates = [string]$count
                        OverrideMaintenanceWindow = (Get-SmsStr $a 'OverrideServiceWindows'); RebootOutsideMaintenanceWindow = (Get-SmsStr $a 'RebootOutsideOfServiceWindows')
                        SuppressReboot = (Get-SmsStr $a 'SuppressReboot')
                    })
            }
        }

        foreach ($batch in (Split-Batch $colIds 20)) {
            $filter = (@($batch | ForEach-Object { "CollectionID = '" + (Protect-Wql $_) + "'" }) -join ' OR ')
            foreach ($cs in (Invoke-SmsQuery "SELECT * FROM SMS_CollectionSettings WHERE $filter")) {
                $cs = Get-SmsFull $cs 'SMS_CollectionSettings' 'CollectionID'
                $col = Get-SmsStr $cs 'CollectionID'
                foreach ($sw in (Get-SmsProp $cs 'ServiceWindows')) {
                    if ($null -eq $sw) { continue }
                    $gmt = ((Get-SmsStr $sw 'IsGMT') -eq 'True')
                    $colName = $col; if ($col -and $names.ContainsKey($col)) { $colName = $names[$col] }
                    $v.MaintenanceWindows.Add([ordered]@{
                            Collection = $colName; Name = (Get-SmsStr $sw 'Name'); Type = (Get-WindowTypeName (Get-SmsStr $sw 'ServiceWindowType'))
                            TypeId = (Get-SmsStr $sw 'ServiceWindowType'); Enabled = (Get-SmsStr $sw 'IsEnabled'); Start = (Fmt (Get-SmsDate $sw 'StartTime' $gmt))
                            DurationMin = (Get-SmsStr $sw 'Duration'); Recurrence = (Get-SmsStr $sw 'RecurrenceType'); Description = (Get-SmsStr $sw 'Description')
                        })
                }
            }
        }

        $comp = @(Invoke-SmsQuery "SELECT CI_ID, Status, LastStatusCheckTime, LastErrorCode, LastEnforcementMessageID FROM SMS_UpdateComplianceStatus WHERE MachineID = $rid")
        $v.ComplianceRows = $comp.Count
        $required = @{}
        foreach ($cRow in $comp) {
            $chk = Get-SmsDate $cRow 'LastStatusCheckTime' $true
            if ($chk -and (-not $v.LastStatusCheck -or $chk -gt $v.LastStatusCheck)) { $v.LastStatusCheck = $chk }
            $st = Get-SmsStr $cRow 'Status'
            if ($st -eq '2') { $required[[uint32](Get-SmsProp $cRow 'CI_ID')] = $cRow }
            elseif ($st -eq '3') { $v.InstalledCount++ }
        }
        foreach ($batch in (Split-Batch @($required.Keys) 25)) {
            $filter = (@($batch | ForEach-Object { "CI_ID = $_" }) -join ' OR ')
            foreach ($u in (Invoke-SmsQuery "SELECT CI_ID, ArticleID, LocalizedDisplayName, IsDeployed, IsSuperseded, IsExpired, DatePosted FROM SMS_SoftwareUpdate WHERE $filter")) {
                $su = ConvertTo-ServerUpdate $u $v.DeployedCIs
                if ($required.ContainsKey($su.CiId)) {
                    $cr = $required[$su.CiId]
                    $le = ConvertTo-ErrorCode (Get-SmsProp $cr 'LastErrorCode')
                    if ($le -and $le -ne '00000000') { $su.LastError = "0x$le" }
                    $su.LastCheck = Get-SmsDate $cr 'LastStatusCheckTime' $true
                }
                $v.Required.Add($su)
            }
        }

        if ($CuPattern) {
            $v.LatestCuInCatalog = @(Invoke-SmsQuery ("SELECT CI_ID, ArticleID, LocalizedDisplayName, IsDeployed, IsSuperseded, IsExpired, DatePosted FROM SMS_SoftwareUpdate WHERE LocalizedDisplayName LIKE '%" + (Protect-Wql $CuPattern) + "%' AND IsExpired = false") |
                    ForEach-Object { ConvertTo-ServerUpdate $_ $v.DeployedCIs }) | Sort-Object { if ($_.DatePosted) { $_.DatePosted } else { [datetime]::MinValue } } -Descending | Select-Object -First 1
        }
        if ($LatestKb) {
            $digits = $LatestKb.ToUpperInvariant().Replace('KB', '')
            $v.LatestMicrosoftKbInCatalog = @(Invoke-SmsQuery ("SELECT CI_ID, ArticleID, LocalizedDisplayName, IsDeployed, IsSuperseded, IsExpired, DatePosted FROM SMS_SoftwareUpdate WHERE ArticleID = '" + (Protect-Wql $digits) + "'") |
                    ForEach-Object { ConvertTo-ServerUpdate $_ $v.DeployedCIs } | Where-Object { -not $CuPattern -or ([string]$_.Title).IndexOf($CuPattern, [StringComparison]::OrdinalIgnoreCase) -ge 0 })
        }
    }
    catch { $v.Error = $_.Exception.Message }
    return $v
}

function Get-WsusDevice([string]$Server, [int]$Port, [bool]$Ssl, [string]$Fqdn, [string]$ShortName) {
    $res = @{ Data = $null; Error = $null }
    $loaded = $false
    try { [void][Reflection.Assembly]::LoadWithPartialName('Microsoft.UpdateServices.Administration'); $loaded = ($null -ne ('Microsoft.UpdateServices.Administration.AdminProxy' -as [type])) } catch { }
    if (-not $loaded) {
        $p = Join-Path $env:ProgramFiles 'Update Services\Api\Microsoft.UpdateServices.Administration.dll'
        if (Test-Path -LiteralPath $p) { try { Add-Type -Path $p; $loaded = $true } catch { } }
    }
    if (-not $loaded) { $res.Error = "WSUS administration API not found on this PC. Install RSAT 'Windows Server Update Services Tools' (or run on the SUP) to enable the WSUS check."; return $res }
    try {
        $srv = [Microsoft.UpdateServices.Administration.AdminProxy]::GetUpdateServer($Server, $Ssl, $Port)
        $target = $null
        foreach ($n in @($Fqdn, $ShortName)) {
            if (-not $n) { continue }
            try { $target = $srv.GetComputerTargetByName($n) } catch { $target = $null }
            if ($target) { break }
        }
        $d = [ordered]@{ Server = "${Server}:$Port" + $(if ($Ssl) { ' (SSL)' } else { '' }) }
        if (-not $target) { $d.Found = 'False'; $res.Data = $d; return $res }
        $d.Found = 'True'
        foreach ($prop in @('FullDomainName', 'IPAddress', 'LastReportedStatusTime', 'LastSyncTime', 'LastSyncResult', 'LastReportedInventoryTime', 'ClientVersion', 'OSDescription', 'RequestedTargetGroupName')) {
            $val = $null
            try { $val = $target.$prop } catch { }
            if ($val -is [datetime]) { if ($val.Year -lt 1980) { $val = $null } else { $val = Fmt ([datetime]::SpecifyKind($val, [DateTimeKind]::Utc).ToLocalTime()) } }
            $d[$prop] = $(if ($null -ne $val) { [string]$val } else { $null })
        }
        try {
            $sum = $target.GetUpdateInstallationSummary()
            foreach ($prop in @('InstalledCount', 'InstalledPendingRebootCount', 'NotInstalledCount', 'DownloadedCount', 'FailedCount', 'UnknownCount', 'NotApplicableCount')) { $d[$prop] = [string]$sum.$prop }
        }
        catch { }
        $res.Data = $d
    }
    catch {
        $ex = $_.Exception; if ($ex.InnerException) { $ex = $ex.InnerException }
        $res.Error = "WSUS query failed: $($ex.Message)"
    }
    return $res
}

#endregion

#region Findings engine ---------------------------------------------------------------------

function Add-Finding([string]$Severity, [string]$Area, [string]$Title, [string]$Detail, [string]$Fix) {
    [void]$script:R.Findings.Add([pscustomobject]@{ Severity = $Severity; Area = $Area; Title = $Title; Detail = $Detail; Fix = $Fix })
}

function Add-UpdateRow([string]$Component, [string]$Installed, [string]$Latest, [string]$Status, [string]$Action, [string]$Severity) {
    [void]$script:R.Updates.Add([pscustomobject]@{ Component = $Component; Installed = $Installed; Latest = $Latest; Status = $Status; Action = $Action; Severity = $Severity })
}

function Add-Note([string]$Text) { [void]$script:R.Notes.Add($Text) }

function Invoke-Step([string]$Name, [scriptblock]$Block) {
    try { & $Block }
    catch {
        $pos = ''
        if ($_.InvocationInfo) { $pos = " (line $($_.InvocationInfo.ScriptLineNumber))" }
        Add-Finding 'Info' 'Analyzer' "Analysis step '$Name' failed" ($_.Exception.GetType().Name + ': ' + $_.Exception.Message + $pos) 'Report this with the bundle; other sections are unaffected.'
    }
}

function Test-SameServer([string]$a, [string]$b) {
    try {
        $ua = [Uri]$a.Trim(); $ub = [Uri]$b.Trim()
        return (($ua.Host.Split('.')[0] -eq $ub.Host.Split('.')[0]) -and $ua.Port -eq $ub.Port)
    }
    catch { return ($a -eq $b) }
}

function Test-DefinitionUpdate([string]$Title) {
    if (-not $Title) { return $false }
    return ($Title -match 'Security Intelligence Update|Definition Update|KB2267602')
}

function Invoke-AnalyzeMeta {
    $C = $script:C
    if ((jbn $C 'Meta.RunAsAdmin') -eq $false) {
        Add-Finding 'Medium' 'Collection' 'Collector was not run as administrator' 'SCCM WMI, some event logs and Windows Update data may be missing, so some checks below are incomplete.' 'Re-run Invoke-UpdateHealthCollector.ps1 from an elevated PowerShell.'
    }
    $errs = ja $C 'Meta.SectionErrors'
    if ($errs.Count -gt 0) {
        Add-Finding 'Info' 'Collection' ((Plural $errs.Count 'collector section') + ' reported errors') ((@($errs | Select-Object -First 10 | ForEach-Object { (js $_ 'Section') + ': ' + (Short (js $_ 'Error') 160) }) -join '; ')) 'Usually harmless (component not installed). Repeated WMI errors point to a broken WMI repository.'
    }
    if ($script:R.CollectedAt -and ((Get-Date) - $script:R.CollectedAt).TotalDays -gt 14) {
        Add-Note ("This bundle was collected " + [int]((Get-Date) - $script:R.CollectedAt).TotalDays + " days ago. Ages (last scan, uptime, etc.) are measured from the collection time; 'latest version' comparisons use today's Microsoft data.")
    }
    if ($script:Ctx.LikelyOffline) { Add-Note 'The device could not resolve its MP/SUP or the internet when collected (likely offline), so connectivity results reflect that.' }
}

function Invoke-AnalyzeWindows {
    $C = $script:C; $X = $script:Ctx
    $build = $X.Build; $ubr = $X.Ubr; $disp = $X.Disp; $edition = $X.Edition
    $isServer = $X.IsServer
    $family = $(if ($isServer) { 'Server' } else { 'Client' })
    $win11 = (-not $isServer -and $build -ge 22000)
    if ($isServer) {
        $product = $ServerNames[$build]
        if (-not $product) { $product = [string](js $C 'System.OSCaption') -replace '^Microsoft\s+', '' }
        if (-not $product) { $product = "Windows Server (build $build)" }
    }
    else { $product = $(if ($win11) { 'Windows 11' } else { 'Windows 10' }) }
    $ltsc = $edition -match 'Enterprise(S|SN)$'
    $entClass = $isServer -or ($edition -match 'Enterprise|Education|ServerRdsh')
    $installedBuild = "$build.$ubr"
    $versionLabel = $(if ($isServer) { $product } elseif ($disp) { "$product $disp" } else { $product })

    # SCCM catalog title for this OS's cumulative update, used by the SCCM server checks
    if ($isServer) {
        if ($ServerCuNames.ContainsKey($build)) { $script:R.CuPattern = "Cumulative Update for $($ServerCuNames[$build]) for $($X.Arch)-based" }
    }
    elseif ($disp) { $script:R.CuPattern = "Cumulative Update for $product Version $disp for $($X.Arch)-based" }

    if ($build -eq 0) { Add-Finding 'Info' 'Windows' 'OS build not present in the bundle' $null 'Check the collector transcript for System errors.'; return }
    if ($script:WinVersions.Count -eq 0 -and $script:WinReleases.Count -eq 0) {
        Add-UpdateRow "$product cumulative update" $installedBuild 'unknown' 'Not checked' 'Microsoft release data unavailable (offline and no cache).' 'Info'
        Add-Finding 'Info' 'Windows' 'Microsoft Windows release data unavailable' 'Run the analyzer once with internet access to build the cache.' $null
        return
    }

    $ver = Find-WinVersion $family $build $ltsc
    $rels = Get-WinReleases $family $build
    $bRels = @($rels | Where-Object { $_.Type -eq 'B' })
    if ($bRels.Count -eq 0) { $bRels = @($rels | Where-Object { $_.Type -ne 'Preview' }) }
    $latestB = $bRels | Select-Object -First 1
    $latestAny = $rels | Select-Object -First 1

    # Version / end of servicing
    if ($ver) {
        $eos = $(if ($entClass) { $ver.EosEnterprise } else { $ver.EosHomePro })
        if (-not $eos) { $eos = $(if ($ver.EosEnterprise) { $ver.EosEnterprise } else { $ver.EosHomePro }) }
        $ended = $false; $eosText = $eos
        $eosDate = [datetime]::MinValue
        if ($eos -and $eos -match 'End of') { $ended = $true }
        elseif ($eos -and [datetime]::TryParse($eos, $Inv, [System.Globalization.DateTimeStyles]::None, [ref]$eosDate)) {
            if ($eosDate.Date -lt (Get-Date).Date) { $ended = $true }
            elseif (($eosDate - (Get-Date).Date).TotalDays -le 120) {
                Add-Finding 'Medium' 'Windows' ("$versionLabel reaches end of support on " + $eosDate.ToString('yyyy-MM-dd', $Inv)) "Edition $edition. After this date it receives no security updates." $(if ($isServer) { 'Plan the in-place upgrade or migration to a supported Windows Server version.' } else { 'Plan the feature update (SCCM servicing plan, feature update deployment, or in-place upgrade task sequence).' })
            }
            $eosText = 'supported until ' + $eosDate.ToString('yyyy-MM-dd', $Inv)
        }
        $newest = Get-NewestWinVersion $family $win11
        $newestText = '?'
        if ($newest) { $newestText = $(if ($isServer) { $n = $ServerNames[$newest.Major]; if ($n) { $n } else { $newest.Version } } else { "$($newest.Version) ($($newest.Major))" }) }
        $featureLabel = $(if ($isServer) { "$product (version)" } else { "$product feature version" })
        $installedLabel = $(if ($isServer) { "$product ($edition)" } else { "$disp ($edition)" })
        if ($ended) {
            Add-Finding 'Critical' 'Windows' "$versionLabel is out of support for the $edition edition" "Microsoft no longer ships security updates for this version/edition (unless the device is enrolled in Extended Security Updates). Microsoft lists: $eos" "Upgrade to a supported version (newest: $newestText). Until then the device will never show as compliant."
            Add-UpdateRow $featureLabel $installedLabel $newestText 'Out of support' $(if ($isServer) { 'In-place upgrade or migration required' } else { 'Feature update required' }) 'Critical'
        }
        else {
            $behindFeature = ($newest -and $newest.Major -ne $build -and -not $ltsc)
            $statusText = $(if ($eosText) { $eosText } else { 'Supported' })
            $latestShown = $(if ($ltsc -and -not $isServer) { 'LTSC' } else { $newestText })
            $act = $(if ($behindFeature) { $(if ($isServer) { "Optional: newer Windows Server available ($newestText)" } else { 'Optional: newer feature update available' }) } else { 'None' })
            Add-UpdateRow $featureLabel $installedLabel $latestShown $statusText $act $(if ($behindFeature) { 'Info' } else { 'OK' })
        }
    }
    else {
        Add-Finding 'Info' 'Windows' "Build $build ($product) is not listed on Microsoft's release information pages" 'Insider/preview build, an unsupported version, or a version newer than the cached data.' 'Run without -Offline to refresh Microsoft data.'
    }

    # Monthly cumulative update for THIS OS version
    if (-not $latestB) { Add-UpdateRow "$product cumulative update" $installedBuild 'unknown' 'Not checked' "No release history found for $product build $build" 'Info'; return }
    $script:R.LatestKb = $latestB.Kb
    $latestText = "$($latestB.BuildText) ($($latestB.Kb), $($latestB.Date))"
    $installedRel = $rels | Where-Object { $_.Ubr -eq $ubr } | Select-Object -First 1
    $installedText = $installedBuild + $(if ($installedRel) { " ($($installedRel.Kb), $($installedRel.Date))" } else { '' })

    if ($ubr -ge $latestB.Ubr) {
        Add-UpdateRow "$product cumulative update" $installedText $latestText 'Current' 'None' 'OK'
    }
    else {
        $behind = @($bRels | Where-Object { $_.Ubr -gt $ubr }).Count
        $ageDays = $(if ($latestB.DateValue) { ((Get-Date).Date - $latestB.DateValue).TotalDays } else { 99 })
        $sev = $(if ($behind -ge 3) { 'Critical' } elseif ($behind -eq 2) { 'High' } elseif ($ageDays -lt 14) { 'Low' } else { 'Medium' })
        $monthsText = Plural $behind 'monthly security update'
        $script:R.MonthsBehind = $behind
        Add-UpdateRow "$product cumulative update" $installedText $latestText "$monthsText behind" "Install $($latestB.Kb)" $sev
        Add-Finding $sev 'Windows' "$versionLabel is $monthsText behind" "Installed build $installedText. Latest security update for $versionLabel is $($latestB.Kb) (build $($latestB.BuildText), released $($latestB.Date))." "Deploy $($latestB.Kb) from SCCM. The SCCM server checks and client findings below explain why it hasn't installed."
    }
    if ($latestAny -and $latestAny.Ubr -gt $latestB.Ubr -and $ubr -lt $latestAny.Ubr -and $latestAny.Type -eq 'OOB') {
        Add-Finding 'Medium' 'Windows' "Out-of-band update $($latestAny.Kb) is available" "Build $($latestAny.BuildText) released $($latestAny.Date) (out-of-band fixes are usually for urgent issues)." 'Check the KB article; import/deploy it in SCCM if it applies to you.'
    }
}

function Get-KindLabel([string]$Kind) {
    switch ($Kind) {
        'Runtime' { return '.NET Runtime' }
        'AspNetCore' { return 'ASP.NET Core Runtime' }
        'WindowsDesktop' { return '.NET Desktop Runtime' }
        'SDK' { return '.NET SDK' }
        default { return $Kind }
    }
}

function Get-SdkBand([string]$v) { $p = ConvertTo-Ver $v; if ($null -eq $p) { return $null }; return "$($p.Major).$($p.Minor).$([math]::Floor($p.Build / 100))xx" }

function Invoke-AnalyzeDotNet {
    $C = $script:C; $X = $script:Ctx
    $release = ji $C 'DotNet.Framework.Release'
    $fv = js $C 'DotNet.Framework.FriendlyVersion'
    if ($null -eq $release) {
        Add-Finding 'Medium' '.NET' 'No .NET Framework 4.x detected' 'The NDP\v4\Full registry key is missing (unusual on Windows 10/11).' 'Repair .NET Framework through Windows Features or an in-place repair.'
    }
    else {
        # Newest Framework this OS can run: 4.8.1 needs Windows 10 21H2+/Windows 11 or Server 2022+; older OSes top out at 4.8
        $supports481 = $(if ($X.IsServer) { $X.Build -ge 20348 } else { $X.Build -ge 19044 })
        $osMax = $(if ($supports481) { '4.8.1' } else { '4.8' })
        $cuNote = 'Monthly Framework security fixes ship in the .NET Framework cumulative update (see missing updates)'
        if ($release -lt 528040) {
            Add-UpdateRow '.NET Framework' "$fv (release $release)" $osMax 'Outdated' "Deploy .NET Framework $osMax" 'Medium'
            Add-Finding 'Medium' '.NET' ".NET Framework $fv is older than 4.8" "Older Framework versions miss current security fixes and some app requirements. The newest version for this OS is $osMax." "Deploy .NET Framework $osMax from SCCM."
        }
        elseif ($release -lt 533320 -and $supports481) {
            Add-UpdateRow '.NET Framework' "$fv (release $release)" '4.8.1' 'Supported' 'Optional: 4.8.1 is available for this OS' 'Info'
        }
        else {
            Add-UpdateRow '.NET Framework' "$fv (release $release)" $osMax 'Current' $cuNote 'OK'
        }
    }

    $installs = ja $C 'DotNet.Installs'
    if ($installs.Count -eq 0) { return }
    if ($script:DotNetChannels.Count -eq 0) {
        Add-Finding 'Info' '.NET' '.NET release metadata unavailable' ("Couldn't download or find cached releases-index.json, so " + (Plural $installs.Count 'install') + ' were not compared.') 'Run with internet access once to build the cache.'
        return
    }
    $newestLts = Get-NewestLts
    $ltsText = $(if ($newestLts) { $newestLts } else { 'the current LTS' })
    $seen = @{}
    foreach ($inst in $installs) {
        $kind = js $inst 'Kind'; $version = js $inst 'Version'; $archLabel = js $inst 'Architecture'
        if (-not $kind -or -not $version) { continue }
        if (@('Runtime', 'AspNetCore', 'WindowsDesktop', 'SDK') -notcontains $kind) { continue }
        $key = "$kind|$version|$archLabel"
        if ($seen.ContainsKey($key)) { continue }
        $seen[$key] = $true

        $label = (Get-KindLabel $kind) + " $version" + $(if ($archLabel) { " ($archLabel)" } else { '' })
        $channel = Get-Channel $version
        if (Test-Preview $version) { Add-UpdateRow $label $version '-' 'Preview build' 'Remove preview builds from production devices' 'Low'; continue }
        $ch = Get-DotNetChannel $channel
        if (-not $ch) { Add-UpdateRow $label $version '?' 'Unknown channel' "Not in Microsoft's release index" 'Info'; continue }

        $installedRelease = $null
        if ($kind -eq 'SDK') {
            $band = Get-SdkBand $version
            $latest = Get-MaxVer @($ch.Releases | ForEach-Object { $_.Sdks } | Where-Object { (Get-SdkBand $_) -eq $band -and -not (Test-Preview $_) })
            if (-not $latest) { $latest = $ch.LatestSdk }
            $withSdk = $ch.Releases | Where-Object { $_.Sdks.Contains($version) } | Select-Object -First 1
            if ($withSdk) { $installedRelease = $withSdk.Version }
        }
        else {
            $latest = Get-MaxVer @($ch.Releases | ForEach-Object { Get-ReleaseComponent $_ $kind } | Where-Object { $_ -and -not (Test-Preview $_) })
            if (-not $latest) { $latest = $ch.LatestRuntime }
        }

        $missedSec = 0; $cves = 0
        foreach ($rel in $ch.Releases) {
            if (-not $rel.Security) { continue }
            if ($kind -eq 'SDK') { $newer = ($installedRelease -and (Compare-Ver $rel.Version $installedRelease) -gt 0) }
            else { $comp = Get-ReleaseComponent $rel $kind; $newer = ($comp -and (Compare-Ver $comp $version) -gt 0) }
            if ($newer) { $missedSec++; $cves += $rel.CveCount }
        }

        $outdated = ($latest -and (Compare-Ver $version $latest) -lt 0)
        $phase = $(if ($ch.SupportPhase) { $ch.SupportPhase } else { '?' })
        $latestShown = $(if ($latest) { $latest } else { '?' })
        $vd = $null
        if ($script:R.DotNetVerdicts) { $vd = $script:R.DotNetVerdicts["$kind|$version|$archLabel"] }
        $usedBy = $null
        if ($vd) { $usedBy = @($vd.Dependents | Where-Object { $_.Kind -ne 'SharedFramework' } | ForEach-Object { $_.Name } | Select-Object -Unique) }
        if (Test-ChannelEol $ch) {
            $eolText = $(if ($ch.EolDate) { " on $($ch.EolDate)" } else { '' })
            $act = "Upgrade apps to .NET $ltsText or remove this runtime"
            $fix = "Move the apps that need it to .NET $ltsText, then uninstall it (or deploy the final $channel patch as a stopgap)."
            if ($vd -and $vd.Removable) { $act = 'Remove: ' + $vd.Verdict.Split('.')[0]; $fix = 'Uninstall it: ' + $vd.HowToRemove }
            elseif ($vd -and $usedBy.Count) { $act = 'Keep until these are upgraded: ' + (@($usedBy | Select-Object -First 3) -join ', '); $fix = "Upgrade or replace the apps that need it (" + ($usedBy -join ', ') + ") to .NET $ltsText, then uninstall it." }
            Add-UpdateRow $label $version $latestShown "Out of support (.NET $channel ended$eolText)" $act 'High'
            $extra = $(if ($missedSec -gt 0) { " It is also missing $(Plural $missedSec 'security release') ($cves CVEs) from before end of support." } else { '' })
            $deps = $(if ($vd) { $(if ($usedBy.Count) { ' Used by: ' + ($usedBy -join ', ') + '.' } else { ' Nothing found on this machine uses it.' }) } else { '' })
            Add-Finding 'High' '.NET' "$(Get-KindLabel $kind) $version is out of support" ".NET $channel reached end of support$eolText and receives no more security fixes.$extra$deps" $fix
        }
        elseif ($outdated) {
            $sev = $(if ($missedSec -gt 0) { 'High' } else { 'Medium' })
            $status = $(if ($missedSec -gt 0) { "$(Plural $missedSec 'security release') behind ($cves CVEs)" } else { 'Patch available' })
            $act = "Update to $latest"
            if ($vd -and $vd.Superseded -and $vd.Removable) { $act = "Remove: newer patch $($vd.Superseded) is installed and its apps use that" }
            Add-UpdateRow $label $version $latest $status $act $sev
            $extra = $(if ($missedSec -gt 0) { " Missed $(Plural $missedSec 'security release') covering $cves CVEs." } else { '' })
            Add-Finding $sev '.NET' "$(Get-KindLabel $kind) $version should be updated to $latest" ".NET $channel ($phase, $($ch.ReleaseType)) latest is $latest.$extra" "Deploy the $latest $(Get-KindLabel $kind) (SCCM application or Microsoft Update 'Developer Tools, Runtimes and Redistributables' / .NET product category), then remove the old version if the installer doesn't."
        }
        else {
            Add-UpdateRow $label $version $latestShown "Current ($phase)" 'None' 'OK'
        }
    }
}

#region .NET dependency analysis -------------------------------------------------------------

$FrameworkByKind = @{ Runtime = 'Microsoft.NETCore.App'; AspNetCore = 'Microsoft.AspNetCore.App'; WindowsDesktop = 'Microsoft.WindowsDesktop.App' }

function Resolve-DotNetFramework([string]$Requested, [string]$RollForward, [string[]]$Available) {
    # Picks the installed framework version an app will run on, following the .NET host's
    # roll-forward rules (default Minor: same major.minor -> its latest patch; otherwise the lowest
    # higher minor in the same major -> its latest patch). Returns $null if the app cannot start.
    $req = ConvertTo-Ver $Requested
    if ($null -eq $req) { return $null }
    $policy = $(if ($RollForward) { $RollForward } else { 'Minor' })
    if ($policy -eq 'Disable') { if (@($Available) -contains $Requested) { return $Requested }; return $null }
    $reqPreview = Test-Preview $Requested
    $parsed = @(foreach ($a in @($Available)) {
            if (-not $a) { continue }
            if ((Test-Preview $a) -and -not $reqPreview) { continue }
            if ((Compare-Ver $a $Requested) -lt 0) { continue }
            $v = ConvertTo-Ver $a
            if ($v) { [pscustomobject]@{ S = $a; V = $v } }
        })
    if ($parsed.Count -eq 0) { return $null }
    $sameMajor = @($parsed | Where-Object { $_.V.Major -eq $req.Major })
    $latestOf = { param($list, $minor) $m = @($list | Where-Object { $_.V.Minor -eq $minor } | Sort-Object { $_.V } -Descending); if ($m.Count) { $m[0].S } }
    switch ($policy) {
        'LatestPatch' { return (& $latestOf $sameMajor $req.Minor) }
        'LatestMinor' { if ($sameMajor.Count) { return (@($sameMajor | Sort-Object { $_.V } -Descending))[0].S }; return $null }
        'LatestMajor' { return (@($parsed | Sort-Object { $_.V } -Descending))[0].S }
        default {
            $hit = & $latestOf $sameMajor $req.Minor
            if ($hit) { return $hit }
            $minors = @($sameMajor | Where-Object { $_.V.Minor -gt $req.Minor } | ForEach-Object { $_.V.Minor } | Sort-Object)
            if ($minors.Count) { return (& $latestOf $sameMajor $minors[0]) }
            if ($policy -eq 'Major') {
                $majors = @($parsed | Where-Object { $_.V.Major -gt $req.Major } | ForEach-Object { $_.V.Major } | Sort-Object)
                if ($majors.Count) {
                    $inMajor = @($parsed | Where-Object { $_.V.Major -eq $majors[0] })
                    $lowMinor = @($inMajor | ForEach-Object { $_.V.Minor } | Sort-Object)[0]
                    return (& $latestOf $inMajor $lowMinor)
                }
            }
            return $null
        }
    }
}

function Find-DotNetUninstall($Item, $Entries) {
    # Matches an installed runtime/SDK to its Programs and Features entry.
    $ver = [regex]::Escape($Item.Version)
    $arch = $Item.Arch
    $pattern = switch ($Item.Kind) {
        'Runtime' { "\.NET( Core)? Runtime.*$ver|\.NET $ver.*Runtime" }
        'AspNetCore' { "ASP\.NET Core.*$ver" }
        'WindowsDesktop' { "Desktop Runtime.*$ver" }
        'SDK' { "SDK.*$ver" }
    }
    $hits = @($Entries | Where-Object { (js $_ 'DisplayName') -match $pattern })
    if ($Item.Kind -eq 'AspNetCore' -or $Item.Kind -eq 'Runtime') {
        $hits += @($Entries | Where-Object { (js $_ 'DisplayName') -match "Windows Server Hosting|Hosting Bundle" -and (js $_ 'DisplayName') -match $ver })
    }
    $archHit = @($hits | Where-Object { (js $_ 'DisplayName') -match "\($arch\)" })
    if ($archHit.Count) { return $archHit[0] }
    if ($hits.Count) { return $hits[0] }
    return $null
}

function Invoke-AnalyzeDotNetDependencies {
    $C = $script:C; $X = $script:Ctx
    $DD = jdict $C 'DotNetDeps'
    if (-not $DD) { return }
    if (-not (jb $DD 'Ran')) { $why = js $DD 'SkippedReason'; if ($why) { Add-Note ".NET dependency scan was not run: $why." }; return }

    $native = $X.Arch
    $items = New-Object System.Collections.Generic.List[object]
    foreach ($i in (ja $C 'DotNet.Installs')) {
        $kind = js $i 'Kind'
        if (@('Runtime', 'AspNetCore', 'WindowsDesktop', 'SDK') -notcontains $kind) { continue }
        $iArch = js $i 'Architecture'
        if (@('x64', 'x86', 'arm64') -notcontains $iArch) { $iArch = $native }
        $items.Add([pscustomobject]@{
                Kind = $kind; Framework = $FrameworkByKind[$kind]; Version = (js $i 'Version'); Arch = $iArch; Path = (js $i 'Path')
                Dependents = (New-Object System.Collections.Generic.List[object]); Breaks = (New-Object System.Collections.Generic.List[object])
                MovesTo = (New-Object System.Collections.Generic.List[string]); InUse = (New-Object System.Collections.Generic.List[string])
                InstalledBy = (New-Object System.Collections.Generic.List[string]); Eol = $false; Superseded = $null
                Verdict = $null; Removable = $false; Severity = 'Info'; Recommendation = $null; HowToRemove = $null
            })
    }
    if ($items.Count -eq 0) { return }

    # Support status and superseded patches
    foreach ($it in $items) {
        $ch = Get-DotNetChannel (Get-Channel $it.Version)
        if ($ch) { $it.Eol = Test-ChannelEol $ch }
        if ($it.Kind -ne 'SDK') {
            $newer = @($items | Where-Object { $_.Kind -eq $it.Kind -and $_.Arch -eq $it.Arch -and (Get-Channel $_.Version) -eq (Get-Channel $it.Version) -and (Compare-Ver $_.Version $it.Version) -gt 0 } |
                    ForEach-Object { $_.Version })
            if ($newer.Count) { $it.Superseded = Get-MaxVer $newer }
        }
    }

    function Get-Available([string]$Framework, [string]$Arch, [string]$ExcludeVersion) {
        @($items | Where-Object { $_.Framework -eq $Framework -and $_.Arch -eq $Arch -and $_.Version -ne $ExcludeVersion } | ForEach-Object { $_.Version })
    }

    # Consumers: apps, shared frameworks, SDKs and running processes
    $consumers = New-Object System.Collections.Generic.List[object]
    foreach ($a in (ja $DD 'Apps')) {
        if (jb $a 'SelfContained') { continue }
        $arch = js $a 'Arch'; if (-not $arch) { $arch = $native }
        foreach ($fw in (ja $a 'Frameworks')) {
            $ck = js $a 'Kind'
            # A runtimeconfig with no .exe beside it and no service/IIS/task pointing at it is usually a
            # tool or plugin inside a package folder, not something that runs on its own.
            if ($ck -eq 'App' -and -not (jb $a 'HasExe') -and -not (js $a 'Context')) { $ck = 'Component' }
            $consumers.Add([pscustomobject]@{
                    Name = (js $a 'App'); Kind = $ck; Context = (js $a 'Context'); Path = (js $a 'Path'); Framework = (js $fw 'Name')
                    Requested = (js $fw 'Version'); RollForward = (js $a 'RollForward'); Arch = $arch; ResolvesTo = $null; Pid = $null
                    OwnerKind = (js $a 'OwnerKind'); OwnerVersion = (js $a 'OwnerVersion')
                })
        }
    }
    foreach ($p in (ja $DD 'RunningProcesses')) {
        if (jb $p 'SelfContained') { continue }
        $root = [string](js $p 'Root')
        $arch = $(if ($root -match '\(x86\)') { 'x86' } elseif ($root -match '\\x64$') { 'x64' } else { $native })
        $consumers.Add([pscustomobject]@{
                Name = (js $p 'Name'); Kind = 'Process'; Context = 'Running now (PID ' + (js $p 'Pid') + ')'; Path = (js $p 'Path'); Framework = (js $p 'Framework')
                Requested = (js $p 'Version'); RollForward = 'Disable'; Arch = $arch; ResolvesTo = $null; Pid = (js $p 'Pid'); OwnerKind = $null; OwnerVersion = $null
            })
    }
    foreach ($c in $consumers) {
        $avail = Get-Available $c.Framework $c.Arch $null
        $c.ResolvesTo = Resolve-DotNetFramework $c.Requested $c.RollForward $avail
        if ($c.ResolvesTo) {
            $it = $items | Where-Object { $_.Framework -eq $c.Framework -and $_.Arch -eq $c.Arch -and $_.Version -eq $c.ResolvesTo } | Select-Object -First 1
            if ($it) {
                $it.Dependents.Add($c)
                if ($c.Kind -eq 'Process') { $it.InUse.Add("$($c.Name) (PID $($c.Pid))") }
            }
        }
    }
    # Simulate removing each item
    foreach ($it in $items) {
        foreach ($c in $it.Dependents) {
            if ($c.Kind -eq 'Process') { continue }
            $alt = Resolve-DotNetFramework $c.Requested $c.RollForward (Get-Available $c.Framework $c.Arch $it.Version)
            if ($alt) { $it.MovesTo.Add("$($c.Name) -> $alt") } else { $it.Breaks.Add($c) }
        }
    }
    # Products whose installer registered a dependency on a .NET runtime (e.g. Visual Studio)
    foreach ($d in (ja $DD 'InstallerDependents')) {
        $key = [string](js $d 'ProviderKey') + ' ' + [string](js $d 'DisplayName') + ' ' + [string](js $d 'Version')
        $names = @(jae $d 'Dependents' | Where-Object { -not (jb $_ 'IsDotNet') -and (js $_ 'Name') } | ForEach-Object { js $_ 'Name' })
        if ($names.Count -eq 0) { continue }
        foreach ($it in $items) {
            if ($key -notmatch [regex]::Escape($it.Version)) { continue }
            $kindHit = switch ($it.Kind) { 'Runtime' { $key -match 'NetCore|NETCore|Runtime' -and $key -notmatch 'AspNet|Desktop' } 'AspNetCore' { $key -match 'AspNet' } 'WindowsDesktop' { $key -match 'Desktop' } 'SDK' { $key -match 'Sdk|SDK|Toolset' } }
            if (-not $kindHit) { continue }
            if ($key -match '(x64|x86|arm64)' -and $Matches[1] -ne $it.Arch) { continue }
            foreach ($n in $names) { if (-not $it.InstalledBy.Contains($n)) { $it.InstalledBy.Add($n) } }
        }
    }

    # Verdicts: SDKs and the frameworks that sit on top of Microsoft.NETCore.App first, then the runtime
    $uninst = ja $DD 'UninstallEntries'
    $devTools = @(jae $DD 'DevTools' | ForEach-Object { js $_ 'DisplayName' })
    foreach ($pass in @('SDK', 'AspNetCore', 'WindowsDesktop', 'Runtime')) {
        foreach ($it in @($items | Where-Object { $_.Kind -eq $pass })) {
            $label = (Get-KindLabel $it.Kind) + " $($it.Version) ($($it.Arch))"
            $appBreaks = @($it.Breaks | Where-Object { $_.Kind -ne 'SharedFramework' -and $_.Kind -ne 'SDK' })
            $fwBreaks = @($it.Breaks | Where-Object { $_.Kind -eq 'SharedFramework' -or $_.Kind -eq 'SDK' })
            $fwBlocking = @($fwBreaks | Where-Object {
                    $o = $_; $owner = $items | Where-Object { $_.Kind -eq $o.OwnerKind -and $_.Version -eq $o.OwnerVersion -and $_.Arch -eq $o.Arch } | Select-Object -First 1
                    -not $owner -or -not $owner.Removable
                })
            $byText = $(if ($it.InstalledBy.Count) { ' Installed as part of: ' + ($it.InstalledBy -join ', ') + ' (remove or update through that product, or it may be reinstalled/break).' } else { '' })
            $useText = $(if ($it.InUse.Count) { ' In use right now by ' + ($it.InUse -join ', ') + ' (stop it or restart after removing).' } else { '' })
            if ($it.Kind -eq 'SDK') {
                $it.Removable = $true
                if ($it.InstalledBy.Count -or $devTools.Count) {
                    $it.Verdict = 'Developer tools installed: remove only through Visual Studio / Build Tools if no longer needed'
                    $it.Recommendation = 'Keep (managed by developer tools)'; $it.Removable = $false
                }
                elseif ($it.Eol) { $it.Verdict = 'Safe to remove: out-of-support SDK and no developer tools on this machine'; $it.Recommendation = 'Remove'; $it.Severity = 'High' }
                else { $it.Verdict = 'Safe to remove unless this machine builds .NET code (SDKs are only needed to compile)'; $it.Recommendation = 'Remove if not a build machine'; $it.Severity = 'Low' }
            }
            elseif ($appBreaks.Count -eq 0 -and $fwBlocking.Count -gt 0 -and @($fwBlocking | Where-Object { $_.Kind -ne 'SDK' }).Count -eq 0) {
                $sdks = @($fwBlocking | ForEach-Object { $_.Name } | Select-Object -Unique)
                $it.Verdict = 'Needed by ' + ($sdks -join ', ') + ' (an SDK runs on the runtime it shipped with). Remove those SDKs first if nobody builds code here'
                $it.Recommendation = 'Keep while the SDK is installed'
                $it.Severity = $(if ($it.Eol) { 'Medium' } else { 'OK' })
            }
            elseif ($appBreaks.Count -gt 0 -or $fwBlocking.Count -gt 0) {
                $names = @($appBreaks + $fwBlocking | ForEach-Object { $(if ($_.Context) { "$($_.Name) [$($_.Context)]" } else { $_.Name }) } | Select-Object -Unique)
                $it.Verdict = 'Do NOT remove: breaks ' + (@($names | Select-Object -First 6) -join ', ') + $(if ($names.Count -gt 6) { " and $($names.Count - 6) more" } else { '' })
                $it.Recommendation = $(if ($it.Eol) { 'Upgrade those apps, then remove' } else { 'Keep' })
                $it.Severity = $(if ($it.Eol) { 'High' } else { 'OK' })
            }
            elseif ($fwBreaks.Count -gt 0) {
                $it.Removable = $true
                $it.Verdict = 'Safe to remove together with ' + (@($fwBreaks | ForEach-Object { $_.Name } | Select-Object -Unique) -join ', ') + ' (nothing else uses them)'
                $it.Recommendation = 'Remove (together)'; $it.Severity = $(if ($it.Eol) { 'High' } elseif ($it.Superseded) { 'Low' } else { 'Info' })
            }
            elseif ($it.Dependents.Count -gt 0 -and $it.MovesTo.Count -gt 0) {
                $it.Removable = $true
                $it.Verdict = 'Safe to remove: its apps roll forward to another installed version (' + (@($it.MovesTo | Select-Object -First 4) -join ', ') + ')'
                $it.Recommendation = $(if ($it.Eol -or $it.Superseded) { 'Remove' } else { 'Optional' }); $it.Severity = $(if ($it.Eol) { 'High' } elseif ($it.Superseded) { 'Low' } else { 'Info' })
            }
            else {
                $it.Removable = $true
                $it.Verdict = 'Safe to remove: nothing found that uses it'
                $it.Recommendation = $(if ($it.Eol) { 'Remove' } elseif ($it.Superseded) { 'Remove (superseded by ' + $it.Superseded + ')' } else { 'Optional' })
                $it.Severity = $(if ($it.Eol) { 'High' } elseif ($it.Superseded) { 'Low' } else { 'Info' })
            }
            if ($it.InstalledBy.Count -and $it.Kind -ne 'SDK' -and $it.Removable) { $it.Recommendation = 'Remove via ' + $it.InstalledBy[0] }
            $it.Verdict += $byText + $useText
            $e = Find-DotNetUninstall $it $uninst
            $tool = switch ($it.Kind) { 'Runtime' { '--runtime' } 'AspNetCore' { '--aspnet-runtime' } 'SDK' { '--sdk' } default { '--runtime' } }
            $cmd = $(if ($e) { $q = js $e 'QuietUninstallString'; if ($q) { $q } else { js $e 'UninstallString' } } else { $null })
            $it.HowToRemove = $(if ($cmd) { "Programs and Features: '$(js $e 'DisplayName')' - $cmd" } else { "Not listed in Programs and Features (installed by another product or copied)." }) +
                " Or Microsoft's .NET Uninstall Tool: dotnet-core-uninstall remove $tool $($it.Version) --$($it.Arch) (try 'dotnet-core-uninstall dry-run' first)."
        }
    }

    # Findings
    $broken = @($consumers | Where-Object { -not $_.ResolvesTo -and $_.Kind -ne 'Process' -and $_.Framework })
    $brokenComp = @($broken | Where-Object { $_.Kind -eq 'Component' })
    if ($brokenComp.Count) {
        Add-Finding 'Low' '.NET' ((Plural $brokenComp.Count '.NET tool/plugin file') + ' asks for a runtime that is not installed') (@($brokenComp | Select-Object -First 5 | ForEach-Object { "$($_.Name) needs $($_.Framework -replace '^Microsoft\.', '') $($_.Requested) ($($_.Path))" }) -join '; ') 'These have no .exe of their own and nothing on the machine was found starting them (often tools shipped inside NuGet or Visual Studio package folders). Usually nothing to do; install the runtime only if someone actually uses them.'
    }
    foreach ($b in ($broken | Where-Object { $_.Kind -ne 'Component' } | Select-Object -First 10)) {
        $where = $(if ($b.Context) { " ($($b.Context))" } else { '' })
        Add-Finding 'High' '.NET' "$($b.Name)$where needs $($b.Framework) $($b.Requested) but no compatible version is installed" ("Roll-forward policy: " + $(if ($b.RollForward) { $b.RollForward } else { 'Minor (default)' }) + "; looked for $($b.Arch) versions. The app will not start (or is already broken). Path: $($b.Path)") "Install the latest $($b.Framework -replace '^Microsoft\.', '') $((Get-Channel $b.Requested)) runtime ($($b.Arch)), or remove the app if it is no longer used."
    }
    $eolRemovable = @($items | Where-Object { $_.Eol -and $_.Removable })
    if ($eolRemovable.Count -gt 0) {
        Add-Finding 'High' '.NET' ((Plural $eolRemovable.Count 'out-of-support .NET install') + ' can be removed without breaking anything found on this machine') (@($eolRemovable | ForEach-Object { (Get-KindLabel $_.Kind) + " $($_.Version) ($($_.Arch))" }) -join ', ') "Uninstall them (commands are in the '.NET dependencies and removal safety' section). Removing unused out-of-support runtimes clears vulnerability findings without touching any app."
    }
    $patchRemovable = @($items | Where-Object { -not $_.Eol -and $_.Superseded -and $_.Removable })
    if ($patchRemovable.Count -gt 0) {
        Add-Finding 'Low' '.NET' ((Plural $patchRemovable.Count 'older .NET patch version') + ' can be removed (apps already use the newer patch)') (@($patchRemovable | ForEach-Object { (Get-KindLabel $_.Kind) + " $($_.Version) -> $($_.Superseded)" }) -join ', ') 'Uninstall the older patches; installers for newer patches do not always remove them.'
    }
    $sdkLoose = @($items | Where-Object { $_.Kind -eq 'SDK' -and $_.Removable })
    if ($sdkLoose.Count -gt 0) {
        Add-Finding 'Low' '.NET' ((Plural $sdkLoose.Count '.NET SDK') + ' installed on a machine with no developer tools') (@($sdkLoose | ForEach-Object { $_.Version }) -join ', ') 'SDKs are only needed to build .NET code. Remove them unless this machine runs builds or dotnet CLI tools.'
    }
    $net35 = jb $C 'DotNet.Framework.Net35Installed'
    $n2 = @(jae $DD 'Net35Consumers')
    if ($net35 -and $n2.Count -eq 0) {
        Add-Finding 'Info' '.NET' '.NET Framework 3.5 is enabled, but no app configured for .NET 2.0/3.5 was found' 'Detection only sees apps with an .exe.config that asks for v2.0; old apps without one are not visible.' 'If you are sure nothing needs it: Disable-WindowsOptionalFeature -Online -FeatureName NetFx3 (test on one machine first).'
    }
    elseif ($n2.Count -gt 0) {
        Add-Note ('.NET Framework 3.5 is needed by ' + (Plural $n2.Count 'app') + ' (configured for .NET 2.0/3.5): ' + (@($n2 | Select-Object -First 5) -join ', ') + '.')
    }
    if (jb $DD 'Truncated') { Add-Note ('The .NET app search hit its time limit after ' + (js $DD 'DirsScanned') + ' folders; some apps may not have been found. Re-collect with a larger -DotNetScanSeconds.') }

    $script:R.DotNetDeps = [pscustomobject]@{ Items = $items; Consumers = $consumers; Broken = $broken; Scan = $DD }
    $script:R.DotNetVerdicts = @{}
    foreach ($it in $items) { $script:R.DotNetVerdicts["$($it.Kind)|$($it.Version)|$($it.Arch)"] = $it }
}

#endregion

function Invoke-AnalyzeWindowsUpdate {
    $C = $script:C; $X = $script:Ctx
    $critical = @('wuauserv', 'CcmExec', 'Winmgmt')
    $important = @('BITS', 'CryptSvc', 'TrustedInstaller', 'msiserver')
    foreach ($s in (ja $C 'WindowsUpdate.Services')) {
        $name = js $s 'Name'; $start = js $s 'StartMode'; $state = js $s 'State'; $display = js $s 'DisplayName'
        if (-not $name) { continue }
        if ($start -eq 'Disabled') {
            $sev = $(if ($critical -contains $name) { 'Critical' } elseif ($important -contains $name) { 'High' } else { 'Medium' })
            $mode = $(if (@('CcmExec', 'Winmgmt', 'CryptSvc') -contains $name) { 'Automatic' } else { 'Manual' })
            Add-Finding $sev 'Services' "$display ($name) is disabled" 'Windows Update / SCCM depend on this service.' "Set-Service $name -StartupType $mode; then find what disabled it (security baseline GPO, hardening script, or third-party tool)."
        }
        elseif ((@('CcmExec', 'Winmgmt', 'CryptSvc') -contains $name) -and $state -ne 'Running') {
            $st = $(if ($state) { $state } else { 'not running' })
            Add-Finding 'High' 'Services' "$display ($name) is $st" 'This service should always be running.' "Start-Service $name; check the System log for Service Control Manager errors (7000/7031/7034)."
        }
    }

    $pol = jdict $C 'WindowsUpdate.Policy'
    $au = jdict $C 'WindowsUpdate.PolicyAU'
    $wuServer = js $pol 'WUServer'
    $useWu = ((ji $au 'UseWUServer') -eq 1)
    $ccmSource = js $C 'Sccm.UpdateSource.ContentLocation'
    if ($X.SccmInstalled) {
        if (-not $wuServer -or -not $useWu) {
            $extra = $(if ($ccmSource) { " CCM_UpdateSource points to $ccmSource." } else { '' })
            Add-Finding 'High' 'Windows Update policy' 'WSUS policy (WUServer / UseWUServer) is not set' ("SCCM writes these as local policy when the client is assigned a software update point. Missing values mean the SUP was never assigned, or a GPO/MDM policy removed them.$extra") "Check boundary groups include a SUP, that WUAHandler.log shows 'Enabling WUA Managed server policy', and that no GPO sets 'Specify intranet Microsoft update service location' to Disabled."
        }
        elseif ($ccmSource -and -not (Test-SameServer $wuServer $ccmSource)) {
            Add-Finding 'High' 'Windows Update policy' 'WSUS server in policy differs from the SCCM software update point' "Policy WUServer = $wuServer, but the SCCM client expects $ccmSource. A domain GPO is overriding SCCM (WUAHandler logs 'Group policy settings were overwritten by a higher authority')." "Remove 'Specify intranet Microsoft update service location' from GPOs that apply to SCCM clients (gpresult /h on the device shows which GPO), then gpupdate /force and run the Software Updates Scan Cycle."
        }
    }
    if ((jbn $C 'WindowsUpdate.RegistryPol.HeaderOk') -eq $false) {
        Add-Finding 'High' 'Windows Update policy' 'Local Group Policy file Registry.pol looks corrupt' "C:\Windows\System32\GroupPolicy\Machine\Registry.pol does not start with the 'PReg' signature. SCCM can't write its WUA policy into a corrupt file (WUAHandler: 'Failed to Add Update Source', 0x80004005)." 'Rename Registry.pol to Registry.pol.old, run gpupdate /force, restart CcmExec, then trigger a Software Updates Scan Cycle.'
    }
    $wufb = New-Object System.Collections.Generic.List[string]
    foreach ($k in @('SetPolicyDrivenUpdateSourceForQualityUpdates', 'SetPolicyDrivenUpdateSourceForFeatureUpdates', 'SetPolicyDrivenUpdateSourceForDriverUpdates', 'SetPolicyDrivenUpdateSourceForOtherUpdates')) {
        if ((ji $pol $k) -eq 0 -and $null -ne (ji $pol $k)) { $wufb.Add($k.Replace('SetPolicyDrivenUpdateSourceFor', '') + ' = Windows Update (cloud)') }
    }
    if ($X.SccmInstalled -and $wufb.Count -gt 0) {
        Add-Finding 'High' 'Windows Update policy' 'Some update types are set to come from Windows Update instead of WSUS/SCCM' (($wufb -join '; ') + ". Those update types won't come from your SUP.") "If SCCM should own updates, set 'Specify source service for specific classes of Windows Updates' to WSUS for each class (or remove the setting), or check the co-management Windows Update policies workload."
    }
    $defer = $false
    if ($pol) { foreach ($k in $pol.Keys) { if ($k -match '^(DeferQualityUpdates|DeferFeatureUpdates|PauseQualityUpdates)') { $defer = $true } } }
    if ($X.SccmInstalled -and $defer -and (ji $pol 'DisableDualScan') -ne 1 -and $wufb.Count -eq 0) {
        Add-Finding 'Medium' 'Windows Update policy' 'Windows Update for Business deferral policies are set alongside WSUS' "Deferral/pause policies with a WSUS server can trigger 'dual scan', where the device scans Microsoft Update instead of your SUP." "Remove WUfB deferral policies for SCCM-managed devices or enable 'Do not allow update deferral policies to cause scans against Windows Update'."
    }
    if ((ji $pol 'TargetReleaseVersion') -eq 1) { Add-Note ("Feature version is pinned by policy: TargetReleaseVersionInfo = " + (js $pol 'TargetReleaseVersionInfo') + " (ProductVersion " + (js $pol 'ProductVersion') + ").") }
    $mdm = jdict $C 'WindowsUpdate.MdmUpdatePolicy'
    if ($mdm -and $mdm.Count -gt 0) {
        $keys = @($mdm.Keys | Where-Object { $_ -notmatch '_(ProviderSet|WinningProvider)$' } | Select-Object -First 8) -join ', '
        Add-Note "MDM (Intune) Windows Update policies are present on the device ($keys). If co-managed, check who owns the Windows Update policies workload."
    }

    # History
    $hist = @(foreach ($h in (ja $C 'WindowsUpdate.History')) {
            $title = js $h 'Title'; if (-not $title) { $title = '' }
            [pscustomobject]@{ Date = (jt $h 'Date'); Title = $title; KB = (js $h 'KB'); Result = (js $h 'Result'); HResult = (js $h 'HResult'); Client = (js $h 'ClientApplicationID') }
        })
    $windowStart = $X.RefNow.AddDays(-$X.Days)
    $fails = @($hist | Where-Object { $_.Date -and $_.Date -ge $windowStart -and ($_.Result -eq 'Failed' -or $_.Result -eq 'Aborted') -and -not (Test-DefinitionUpdate $_.Title) })
    if ($fails.Count -gt 0) {
        $groups = $fails | Group-Object { $(if ($_.KB) { $_.KB } else { Short $_.Title 60 }) + '|' + $_.HResult } | Sort-Object Count -Descending | Select-Object -First 10
        $lines = foreach ($g in $groups) {
            $first = $g.Group[0]
            $lastDate = ($g.Group | Sort-Object Date -Descending | Select-Object -First 1).Date
            $err = Get-ErrorText $first.HResult; if (-not $err) { $err = $first.HResult }
            $nm = $(if ($first.KB) { $first.KB } else { Short $first.Title 60 })
            "${nm}: $err x$($g.Count), last $(Fmt $lastDate)"
        }
        Add-Finding 'High' 'Windows Update' ((Plural $fails.Count 'update install failure') + " in the last $($X.Days) days") (@($lines) -join ' | ') (Get-FixForCodes @($fails | ForEach-Object { $_.HResult }))
    }
    $oks = @($hist | Where-Object { ($_.Result -eq 'Succeeded' -or $_.Result -eq 'SucceededWithErrors') -and $_.Date -and -not (Test-DefinitionUpdate $_.Title) })
    $lastOk = $null
    if ($oks.Count -gt 0) { $lastOk = ($oks | Sort-Object Date -Descending | Select-Object -First 1).Date }
    if ($hist.Count -gt 0) {
        if (-not $lastOk) {
            Add-Finding 'High' 'Windows Update' 'No successful update installs in Windows Update history' ("Only definition updates or failures were found in " + (Plural $hist.Count 'history entry') + '.') 'Work through the SCCM scan/deployment findings; if the client scans fine, check content download (CAS.log) and install errors (WUAHandler.log).'
        }
        elseif (($X.RefNow - $lastOk).TotalDays -gt 45) {
            Add-Finding 'High' 'Windows Update' ("Last successful update install was " + [int]($X.RefNow - $lastOk).TotalDays + ' days ago') ("Last success: " + (Fmt $lastOk)) 'See SCCM scan and deployment findings.'
        }
    }
    $lastCu = $hist | Where-Object { $_.Title -match 'Cumulative Update for Windows' -and $_.Result -eq 'Succeeded' } | Sort-Object Date -Descending | Select-Object -First 1
    if ($lastCu) { Add-Note "Last cumulative update installed: $($lastCu.Title) on $(Fmt $lastCu.Date) via $($lastCu.Client)." }

    # Reboot, uptime, disk, clock
    $up = jd $C 'System.UptimeDays'
    if (jb $C 'PendingReboot.Any') {
        $u = $(if ($null -ne $up) { $up } else { 0 })
        $reasons = @(jae $C 'PendingReboot.Reasons') -join ', '
        Add-Finding $(if ($u -gt 7) { 'High' } else { 'Medium' }) 'Restart' "Restart pending ($reasons)" ("Uptime " + $u.ToString('0.#', $Inv) + " days. Windows and SCCM won't install further updates until the pending restart completes.") "Restart the device. If it keeps coming back, check deployments with 'Suppress restart' and the RebootCoordinator.log."
    }
    elseif ($null -ne $up -and $up -gt 30) {
        Add-Finding 'Medium' 'Restart' ("Device hasn't restarted in " + [int]$up + ' days') 'Long uptime often hides a stuck servicing operation.' 'Restart and re-run the scan cycle.'
    }
    $free = jd $C 'System.SystemDriveFreeGB'
    if ($null -ne $free -and $free -lt 20) {
        $drv = js $C 'System.SystemDrive'; if (-not $drv) { $drv = 'C:' }
        Add-Finding $(if ($free -lt 10) { 'High' } else { 'Medium' }) 'Disk' ("Only " + $free.ToString('0.#', $Inv) + " GB free on $drv") 'Cumulative updates need roughly 10-20 GB free to download, stage and install (plus the SCCM cache).' 'Free space: Disk Cleanup (Windows Update Cleanup), clear old ccmcache content, DISM /Online /Cleanup-Image /StartComponentCleanup.'
    }
    $sd = jd $C 'WindowsUpdate.SoftwareDistributionSizeMB'
    if ($null -ne $sd -and $sd -gt 10240) {
        Add-Finding 'Low' 'Disk' ("SoftwareDistribution folder is " + ($sd / 1024).ToString('0.#', $Inv) + ' GB') 'Large stale download/datastore content.' 'Stop wuauserv and bits, rename C:\Windows\SoftwareDistribution, restart services, run a scan.'
    }
    $tsrc = js $C 'TimeSync.Source'
    if ($tsrc -and $tsrc -match 'Local CMOS|Free-running') {
        Add-Finding 'Medium' 'Time' "Clock is not syncing from a time source ($tsrc)" 'Clock drift breaks Kerberos and TLS/certificate validation to the MP and SUP.' 'w32tm /resync /rediscover; check domain hierarchy time sync and UDP 123.'
    }
    if (jb $C 'WindowsUpdate.Dism.Ran') {
        $dism = [string](js $C 'WindowsUpdate.Dism.Output')
        if ($dism -match 'repairable' -or ($dism -match 'corrupt' -and $dism -notmatch 'No component store corruption')) {
            Add-Finding 'High' 'Servicing' 'Component store corruption detected (DISM)' (Short $dism 400) "DISM /Online /Cleanup-Image /RestoreHealth (add /Source:wim:<install.wim>:1 /LimitAccess if the device can't reach Windows Update), then sfc /scannow."
        }
        elseif ($dism -match 'No component store corruption') { Add-Note 'DISM CheckHealth: no component store corruption detected.' }
    }
    $scanErr = js $C 'WindowsUpdate.Scan.Error'
    if ($scanErr) {
        $code = js $C 'WindowsUpdate.Scan.ErrorCode'
        Add-Finding 'Medium' 'Windows Update' ("Windows Update scan during collection failed (" + (js $C 'WindowsUpdate.Scan.Mode') + ')') ((Get-ErrorText $code) + ' ' + (Short $scanErr 300)) (Get-FixForCodes @($code))
    }
    if (jb $C 'WindowsUpdate.Scan.Ran') {
        $missing = ja $C 'WindowsUpdate.Scan.Missing'
        $crit = @($missing | Where-Object { (js $_ 'Severity') -eq 'Critical' }).Count
        if ($missing.Count -gt 0) {
            Add-Finding $(if ($crit -gt 0) { 'High' } else { 'Medium' }) 'Windows Update' ((Plural $missing.Count 'missing update') + ' found by the ' + (js $C 'WindowsUpdate.Scan.Mode') + ' scan' + $(if ($crit -gt 0) { " ($crit critical)" } else { '' })) (@($missing | Select-Object -First 8 | ForEach-Object { (js $_ 'KB') + ' ' + (Short (js $_ 'Title') 80) }) -join '; ') "See 'Missing updates' below; compare with the SCCM server view to see if they are deployed."
        }
    }
    if ((jbn $C 'SecureBoot.Enabled') -eq $true) {
        $sbStatus = js $C 'SecureBoot.Servicing.UEFICA2023Status'
        if ($sbStatus -and $sbStatus -ne 'Updated') {
            Add-Finding 'Medium' 'Secure Boot' "Secure Boot 2023 certificate update not complete (status: $sbStatus)" "Microsoft's original Secure Boot certificates began expiring in 2026; devices need the 2023 CA certificates to keep receiving boot-component updates." "Make sure the latest cumulative update is installed and the device has restarted; follow Microsoft's Secure Boot certificate update guidance for your hardware."
        }
    }
}

function Invoke-AnalyzeSccmClient {
    $C = $script:C; $X = $script:Ctx
    if (-not $X.SccmInstalled) {
        Add-Finding 'Critical' 'SCCM client' 'ConfigMgr client is not installed (no CcmExec service)' 'Without the client the device never receives Software Center updates.' 'Install the client: ccmsetup.exe /mp:<MP FQDN> SMSSITECODE=<code> (or client push).'
        return
    }
    if ((jbn $C 'Sccm.NamespaceOk') -eq $false) {
        Add-Finding 'Critical' 'SCCM client' 'CCM WMI namespace is missing or broken' (Short (js $C 'Sccm.NamespaceError') 300) 'winmgmt /verifyrepository; if inconsistent winmgmt /salvagerepository; then ccmsetup.exe /forceinstall to rebuild the client.'
    }
    $state = js $C 'Sccm.ServiceState'
    if ($state -and $state -ne 'Running') { Add-Finding 'Critical' 'SCCM client' "SMS Agent Host (CcmExec) is $state" 'The client does nothing while this service is stopped.' 'Start-Service CcmExec; check System log events 7031/7034 for crashes.' }
    if (-not (js $C 'Sccm.SiteCode')) { Add-Finding 'Critical' 'SCCM client' 'Client is not assigned to a site' 'No AssignedSiteCode in the registry.' 'Check boundary groups for site assignment, or reinstall with SMSSITECODE=<code>.' }
    if (-not (js $C 'Sccm.ManagementPoint')) { Add-Finding 'High' 'SCCM client' 'Client has no current management point' 'SMS_Authority.CurrentManagementPoint is empty.' 'Check LocationServices.log and boundary groups; confirm the MP is healthy.' }

    $nsChecked = ($null -ne (js $C 'Sccm.NamespaceOk'))
    $sum = jdict $C 'Sccm.SumConfig'
    if ($nsChecked -and -not $sum) {
        Add-Finding 'High' 'SCCM client' 'Software Updates client settings policy not found' 'CCM_SoftwareUpdatesClientConfig is missing from ActualConfig; the client may not have received machine policy.' 'Trigger Machine Policy Retrieval; check PolicyAgent.log and client settings deployment.'
    }
    elseif ($sum) {
        $enabled = jbn $sum 'ComponentEnabled'; if ($null -eq $enabled) { $enabled = jbn $sum 'Enabled' }
        if ($enabled -eq $false) { Add-Finding 'Critical' 'SCCM client' 'Software Updates are disabled in client settings' 'CCM_SoftwareUpdatesClientConfig.ComponentEnabled = False.' "Enable 'Software Updates' in the client settings deployed to this device's collections." }
    }
    $source = js $C 'Sccm.UpdateSource.ContentLocation'
    if ($nsChecked -and -not $source) {
        Add-Finding 'High' 'SCCM client' 'Client has no software update point (CCM_UpdateSource empty)' "The client hasn't been told which SUP to scan against." 'Check boundary groups include a SUP, the SUP role is healthy (WCM.log/WSUSCtrl.log), and LocationServices.log on the client.'
    }

    $lastScan = jt $C 'Sccm.LastSuccessfulScan'
    $lastFail = jt $C 'Sccm.LastScanFailure'
    if (-not $lastScan) {
        $d = $(if ($lastFail) { "Last scan failure: $(Fmt $lastFail)." } else { 'WUAHandler.log/ScanAgent.log show no completed scan.' })
        Add-Finding 'High' 'SCCM client' "No successful software update scan in the last $($X.Days) days of CCM logs" $d "Run the 'Software Updates Scan Cycle' action and read WUAHandler.log; see scan failure details below."
    }
    elseif (($X.RefNow - $lastScan).TotalDays -gt 7) {
        $d = "Last success $(Fmt $lastScan)" + $(if ($lastFail) { ", last failure $(Fmt $lastFail)" } else { '' })
        Add-Finding 'High' 'SCCM client' ("Last successful update scan was " + [int]($X.RefNow - $lastScan).TotalDays + ' days ago') $d 'Trigger a scan cycle and check WUAHandler.log.'
    }
    else { Add-Note "Last successful SCCM update scan: $(Fmt $lastScan)." }

    foreach ($s in (ja $C 'Sccm.LogSignatures')) {
        $id = js $s 'Id'
        if (-not $id -or $id -eq 'SCAN_OK') { continue }
        $hits = ji $s 'Hits'; if ($null -eq $hits) { $hits = ji $s 'Count' }; if ($null -eq $hits) { $hits = 0 }
        Add-Finding (Get-SevName (js $s 'Severity')) 'SCCM logs' ((js $s 'Title') + " (${hits}x, last " + (Fmt (jt $s 'LastSeen')) + ' in ' + (js $s 'LastLog') + '.log)') (Short (js $s 'Sample') 400) $SignatureFixes[$id]
    }
    $codes = jdict $C 'Sccm.LogErrorCodes'
    if ($codes -and $codes.Count -gt 0) {
        $decoded = @($codes.Keys | Sort-Object { [long](jl $codes.$_ $null) } -Descending | Select-Object -First 8 | ForEach-Object {
                $t = Get-ErrorText $_; if (-not $t) { $t = $_ }
                "$t x$($codes[$_])"
            })
        Add-Finding 'Info' 'SCCM logs' "Error codes seen in CCM logs (top $($decoded.Count))" ($decoded -join ' | ') (Get-FixForCodes @($codes.Keys))
    }
    $wsusLog = js $C 'Sccm.WsusUrlFromLog'
    if ($wsusLog -and $source -and -not (Test-SameServer $wsusLog $source)) { Add-Note "WUAHandler.log last referenced $wsusLog while CCM_UpdateSource is $source." }

    $scu = ja $C 'Sccm.SoftwareCenterUpdates'
    $errored = @($scu | Where-Object { (ji $_ 'EvaluationState') -eq 13 -or ((jl $_ 'ErrorCode') -ne $null -and (jl $_ 'ErrorCode') -ne 0) })
    if ($errored.Count -gt 0) {
        $detail = @($errored | Select-Object -First 8 | ForEach-Object {
                $t = Get-ErrorText (js $_ 'ErrorCode'); if (-not $t) { $t = Get-EvalStateName (ji $_ 'EvaluationState') }
                'KB' + (js $_ 'ArticleID') + ' ' + (Short (js $_ 'Name') 60) + ": $t"
            }) -join ' | '
        Add-Finding 'High' 'Software Center' ((Plural $errored.Count 'deployed update') + ' in an error state in Software Center') $detail ((Get-FixForCodes @($errored | ForEach-Object { js $_ 'ErrorCode' })) + ' Retry from Software Center or run the Software Updates Deployment Evaluation Cycle.')
    }
    $waitMw = @($scu | Where-Object { (ji $_ 'EvaluationState') -eq 14 }).Count
    if ($waitMw -gt 0) { Add-Finding 'Medium' 'Software Center' ((Plural $waitMw 'update') + ' waiting for a maintenance window') 'EvaluationState = WaitServiceWindow.' $SignatureFixes['NO_SERVICE_WINDOW'] }
    $waitReboot = @($scu | Where-Object { @(8, 9, 10) -contains (ji $_ 'EvaluationState') }).Count
    if ($waitReboot -gt 0) { Add-Finding 'Medium' 'Software Center' ((Plural $waitReboot 'update') + ' installed and waiting for a restart') $null 'Restart the device to finish installation.' }
    if ($scu.Count -gt 0) {
        $summary = @($scu | Group-Object { $n = Get-EvalStateName (ji $_ 'EvaluationState'); if ($n) { $n } else { '?' } } | ForEach-Object { "$($_.Name) $($_.Count)" }) -join ', '
        Add-Note ("Software Center shows " + (Plural $scu.Count 'deployed update') + ": $summary.")
    }
    $clientMissing = @(jae $C 'Sccm.UpdateStatus' | Where-Object { (js $_ 'Status') -eq 'Missing' }).Count
    if ($clientMissing -gt 0 -and $scu.Count -eq 0) {
        Add-Finding 'Medium' 'SCCM client' ("Client scan reports " + (Plural $clientMissing 'missing update') + ' but none are deployed to it') "CCM_UpdateStatus lists them as Missing, yet Software Center has no update deployments." "Deploy the needed software update groups to a collection containing this device (see SCCM server view), or check that the device is in the expected collections."
    }

    $mws = ja $C 'Sccm.ServiceWindows'
    if ($mws.Count -gt 0) {
        $applicable = @($mws | Where-Object { @(1, 4) -contains (ji $_ 'Type') }).Count -gt 0
        if (-not $applicable) { Add-Finding 'Info' 'Maintenance windows' "Device has maintenance windows, none of type 'All deployments' or 'Software updates'" ((Plural $mws.Count 'window') + ' found. Verify updates can install when you expect.') "Review the maintenance windows on the device's collections." }
        $shortOnes = @($mws | Where-Object { $t = ji $_ 'Type'; $du = jl $_ 'Duration'; (@(1, 4) -contains $t) -and $du -gt 0 -and $du -lt 3600 }).Count
        if ($shortOnes -gt 0) { Add-Finding 'Low' 'Maintenance windows' ((Plural $shortOnes 'maintenance window') + ' shorter than 60 minutes') "Cumulative updates default to a 60+ minute max run time and won't start in a shorter window." "Lengthen the windows or lower the update's maximum run time." }
    }
    $cacheMb = jd $C 'Sccm.Cache.SizeMB'
    if ($null -ne $cacheMb -and $cacheMb -gt 0 -and $cacheMb -lt 10240) {
        Add-Finding 'Low' 'SCCM client' ("ccmcache is only " + ($cacheMb / 1024).ToString('0.#', $Inv) + ' GB') 'Feature updates and large cumulative updates can exceed a small cache.' 'Raise the client cache size in client settings (10-25 GB is common).'
    }
    $evalSummary = js $C 'Sccm.CcmEval.Summary'
    $failedChecks = @(jae $C 'Sccm.CcmEval.Checks' | Where-Object { $res = [string](js $_ 'Result'); $res.Length -gt 0 -and $res -ne 'Passed' -and $res -ne 'Not Applicable' })
    if ($failedChecks.Count -gt 0 -or ($evalSummary -and $evalSummary -ne 'Passed')) {
        $t = $(if ($evalSummary) { $evalSummary } else { 'failures' })
        Add-Finding 'High' 'SCCM client' "CCMEval health check: $t" (@($failedChecks | Select-Object -First 8 | ForEach-Object { (Short (js $_ 'Description') 80) + ' = ' + (js $_ 'Result') }) -join ' | ') 'Review CcmEval.log; repair the client (ccmrepair.exe or ccmsetup /forceinstall).'
    }
    $failedApps = @(jae $C 'Sccm.Applications' | Where-Object { $e = jl $_ 'ErrorCode'; $null -ne $e -and $e -ne 0 })
    if ($failedApps.Count -gt 0) {
        Add-Finding 'Medium' 'Software Center' ((Plural $failedApps.Count 'application') + ' with install errors in Software Center') (@($failedApps | Select-Object -First 8 | ForEach-Object { $t = Get-ErrorText (js $_ 'ErrorCode'); if (-not $t) { $t = js $_ 'ErrorCode' }; (js $_ 'Name') + ": $t" }) -join ' | ') $SignatureFixes['APP_FAIL']
    }
    if (jb $C 'Sccm.CoManagement.IntuneEnrolled') {
        $flags = js $C 'Sccm.CoManagement.CoManagementFlags'
        Add-Note ("Device is MDM-enrolled (co-managed" + $(if ($flags) { ", flags $flags" } else { '' }) + "). If the 'Windows Update policies' workload is moved to Intune, SCCM software update deployments stop applying.")
    }
}

function Invoke-AnalyzeDiagnostics {
    $C = $script:C; $X = $script:Ctx
    $D = jdict $C 'Diagnostics'
    if (-not $D) { return }

    # Partitions that Windows servicing needs room on
    foreach ($p in (ja $D 'Partitions')) {
        $type = [string](js $p 'Type'); $free = jd $p 'FreeMB'; $size = jd $p 'SizeMB'
        if ($null -eq $free) { continue }
        if (($type -match 'System' -and $free -lt 15) -or ($type -match 'Recovery' -and $free -lt 50)) {
            Add-Finding 'Medium' 'Disk' ("$type partition has only " + [int]$free + " MB free (of " + [int]$size + ' MB)') 'Cumulative and WinRE/boot updates write to the EFI/System and Recovery partitions; too little room there fails installs with 0x800F0922.' "Extend the partition or free space on it (Microsoft's 'resize the recovery partition' guidance), then retry the update."
        }
    }
    foreach ($v in (ja $D 'Volumes')) {
        $letter = js $v 'DriveLetter'; $free = jd $v 'FreeMB'; $cap = jd $v 'CapacityMB'
        if (-not $letter -or $null -eq $free -or -not $cap) { continue }
        if ($letter -eq (js $C 'System.SystemDrive')) { continue }   # system drive handled elsewhere
        if ($free / $cap -lt 0.05 -and $free -lt 5120) { Add-Finding 'Low' 'Disk' ("$letter is almost full (" + [math]::Round($free / 1024, 1) + ' GB free)') 'Not the system drive, but the SCCM cache or SoftwareDistribution may have been moved there.' 'Free space on that drive.' }
    }
    $winre = js $D 'WinRE.Status'
    if ($winre -and $winre -notmatch 'Enabled') { Add-Finding 'Low' 'Servicing' "Windows Recovery Environment is $winre" 'Some cumulative updates also service WinRE; a disabled or broken WinRE can fail that part of the update.' 'reagentc /enable (check reagentc /info), or fix the Recovery partition.' }

    # Restart blockers
    $hiber = ji $D 'FastStartup.HiberbootEnabled'; $hibernate = ji $D 'FastStartup.HibernateEnabled'
    $pending = jb $C 'PendingReboot.Any'
    $up = jd $C 'System.UptimeDays'
    if (-not $X.IsServer -and $hiber -eq 1 -and $hibernate -ne 0) {
        if ($pending -or ($null -ne $up -and $up -gt 7)) {
            Add-Finding 'High' 'Restart' 'Fast Startup is on, so "Shut down" never really restarts Windows' ("Uptime is " + $(if ($null -ne $up) { $up.ToString('0.#', $Inv) } else { '?' }) + ' days' + $(if ($pending) { ' with a restart pending' } else { '' }) + '. With Fast Startup, shutting down hibernates the kernel, so pending updates are never finalized; only Restart does that.') 'Tell users to use Restart, or turn Fast Startup off by GPO (Computer Configuration > Administrative Templates > System > Shutdown > Require use of fast startup = Disabled, or HiberbootEnabled = 0).'
        }
        else { Add-Note 'Fast Startup is enabled. If users shut down instead of restarting, pending updates will not finish.' }
    }
    if (jb $D 'Battery.OnBattery') { Add-Finding 'Low' 'Restart' ("Device was on battery (" + (js $D 'Battery.ChargePercent') + '% charge) when collected') 'Software updates and restarts are often deferred on battery.' 'Plug it in during the maintenance window.' }
    $rb = jdict $D 'CcmRebootData'
    if ($rb -and $rb.Count -gt 0) {
        $by = jl $rb 'RebootBy'
        $byText = $null
        $byDate = $null
        try {
            if ($by -gt 1000000000 -and $by -lt 4000000000) { $byDate = ([datetime]'1970-01-01Z').ToUniversalTime().AddSeconds($by).ToLocalTime() }   # Unix seconds
            elseif ($by -gt 100000000000000000) { $byDate = [datetime]::FromFileTimeUtc($by).ToLocalTime() }                                     # FILETIME
        }
        catch { $byDate = $null }
        if ($byDate) { $byText = Fmt $byDate }
        $hard = jb $rb 'HardReboot'
        if ($byText -and $byDate -lt $X.RefNow) {
            Add-Finding 'High' 'Restart' "SCCM's restart deadline ($byText) has passed but the device hasn't restarted" ('The SCCM client is waiting to restart' + $(if ($hard) { ' (hard reboot required)' } else { '' }) + '. Something is blocking or postponing it: a logged-on user postponing, a suppressed restart, or a stuck shutdown.') 'Restart the device. Check RebootCoordinator.log and the "Restart blockers" evidence below; review the client setting "Configuration Manager can force a device to restart".'
        }
        elseif ($byText) { Add-Note "SCCM has a restart scheduled by $byText." }
    }
    $sessions = js $D 'Sessions'
    $consoleUser = js $D 'ConsoleUser'
    if ($pending -and ($sessions -or $consoleUser)) {
        Add-Note ('Users signed in while a restart is pending: ' + $(if ($consoleUser) { "$consoleUser (console)" } else { '' }) + $(if ($sessions) { '; sessions: ' + (Short $sessions 200) } else { '' }) + '. SCCM waits for or prompts these users before restarting.')
    }
    $rbEvents = @(jae $C 'Events' | Where-Object { (js $_ 'Tag') -eq 'RestartBlock' })
    if ($rbEvents.Count -gt 0) {
        Add-Finding 'Medium' 'Restart' ((Plural $rbEvents.Count 'application') + ' blocked or delayed a shutdown/restart (Restart Manager)') (@($rbEvents | Select-Object -First 4 | ForEach-Object { Short (js $_ 'Message') 160 }) -join ' | ') 'Close or update the listed applications; consider forcing restarts in the deployment once users have been notified.'
    }
    $lastRestart = @(jae $C 'Events' | Where-Object { (ji $_ 'Id') -eq 1074 } | Sort-Object { [string](js $_ 'Time') } -Descending) | Select-Object -First 1
    if ($lastRestart) { Add-Note ('Last planned restart/shutdown (event 1074) at ' + (Fmt (jt $lastRestart 'Time')) + ': ' + (Short (js $lastRestart 'Message') 220)) }

    # Something running that blocks installs
    $stuck = @(jae $D 'BusyProcesses' | Where-Object { (jl $_ 'RunningMinutes') -ge 120 -and @('msiexec', 'TiWorker', 'wusa', 'DismHost', 'dism', 'setup', 'SetupHost', 'ccmsetup') -contains (js $_ 'Name') })
    if ($stuck.Count -gt 0) {
        $list = @($stuck | ForEach-Object { (js $_ 'Name') + ' (PID ' + (js $_ 'Id') + ', running ' + [math]::Round((jl $_ 'RunningMinutes') / 60, 1) + ' h)' }) -join ', '
        Add-Finding 'High' 'Blocked' "An installer has been running for hours: $list" 'Windows Installer and the servicing stack run one install at a time. A hung installer makes every update and application install wait or fail (0x80070652 "another installation is already in progress").' 'Find what launched it (parent process / AppEnforce.log), end it or restart the device, then trigger the Software Updates Deployment Evaluation Cycle.'
    }
    elseif ((jb $D 'MsiBusy') -and @(jae $D 'BusyProcesses').Count -gt 0) {
        Add-Finding 'Medium' 'Blocked' 'Windows Installer was busy when collected' (@(jae $D 'BusyProcesses' | ForEach-Object { js $_ 'Name' }) -join ', ') 'If this persists, another install is stuck; see the processes listed and restart if needed.'
    }
    if (jb $D 'PendingXml.Present') {
        Add-Finding 'Medium' 'Blocked' ('Windows servicing operations are pending (pending.xml, last written ' + (Fmt (jt $D 'PendingXml.LastWrite')) + ')') 'Component servicing is waiting for a restart to finish; new cumulative updates will not install until it completes.' 'Restart the device. If pending.xml is still there after a restart, the servicing stack is stuck: check CBS.log, then DISM /Online /Cleanup-Image /RestoreHealth.'
    }

    # Servicing / CBS
    $cbsCount = ji $D 'CbsErrors.Count'
    if ($cbsCount -gt 0) {
        $codes = jdict $D 'CbsErrors.Codes'
        $codeText = $(if ($codes -and $codes.Count -gt 0) { (@($codes.Keys | Select-Object -First 5 | ForEach-Object { $t = Get-ErrorText $_; if (-not $t) { $t = $_ }; "$t x$($codes[$_])" }) -join ' | ') } else { '' })
        $last = jae $D 'CbsErrors.Recent' | Select-Object -Last 1
        Add-Finding $(if ($cbsCount -ge 20) { 'High' } else { 'Medium' }) 'Servicing' ("$cbsCount servicing (CBS) error(s) in the last $($X.Days) days") ("$codeText" + $(if ($last) { ' | Latest: ' + (Short (js $last 'Message') 200) } else { '' })) (Get-FixForCodes @($(if ($codes) { $codes.Keys } else { @() })))
    }

    # WMI, certificates, scheduled cycles
    $wmi = js $D 'WmiRepository'
    if ($wmi -and $wmi -match 'inconsistent|not consistent') { Add-Finding 'Critical' 'WMI' 'WMI repository is inconsistent' (Short $wmi 200) 'winmgmt /salvagerepository, then repair the SCCM client (ccmsetup.exe /forceinstall).' }
    foreach ($cert in (ja $D 'SmsCertificates')) {
        if (jb $cert 'Expired') { Add-Finding 'High' 'SCCM client' ('SCCM client certificate expired on ' + (Fmt (jt $cert 'NotAfter'))) ((js $cert 'FriendlyName') + ' ' + (js $cert 'Subject')) 'Stop CcmExec, delete the expired certificates from the LocalMachine\SMS store, start CcmExec (it re-creates them), or renew the PKI client certificate.' }
    }
    foreach ($sch in (ja $D 'ClientSchedules')) {
        $name = js $sch 'Schedule'; $last = jt $sch 'LastTriggerTime'
        if ($name -match 'Scan|Policy|Deployment Evaluation' -and $last -and ($X.RefNow - $last).TotalDays -gt 7) {
            Add-Finding 'Medium' 'SCCM client' ("Scheduled '$name' cycle last ran " + [int]($X.RefNow - $last).TotalDays + ' days ago') "Last run $(Fmt $last). The client's own schedule isn't firing, which points to CcmExec problems or the device being off/asleep at the scheduled times." 'Check CcmExec health and the client settings schedules; keep the device on during the maintenance window.'
        }
    }

    # Updates paused from Settings (Windows 10/11)
    $ux = jdict $C 'WindowsUpdate.UxSettings'
    if ($ux) {
        foreach ($k in @('PauseUpdatesExpiryTime', 'PauseQualityUpdatesEndTime', 'PauseFeatureUpdatesEndTime')) {
            $until = jt $ux $k
            if ($until -and $until -gt $X.RefNow) {
                Add-Finding 'Medium' 'Policy' ("Updates are paused in Settings until " + (Fmt $until)) "Windows Update > Pause updates ($k) is set on the device." 'Resume updates in Settings, or block pausing with the policy "Remove access to Pause updates feature".'
                break
            }
        }
    }
}

function Invoke-AnalyzeProbe {
    $C = $script:C
    $P = jdict $C 'Probe'
    if (-not $P) { return }
    if (-not (jb $P 'Ran')) {
        $why = js $P 'SkippedReason'
        if ($why -and $why -notmatch 'No SCCM client') { Add-Note "Forced SCCM check-in was not run: $why." }
        return
    }
    $result = js $P 'ScanResult'
    $mins = js $P 'Minutes'
    $failedActions = @(jae $P 'Actions' | Where-Object { -not (jb $_ 'Triggered') })
    if ($failedActions.Count -gt 0) {
        Add-Finding 'High' 'Forced check-in' ((Plural $failedActions.Count 'client action') + " couldn't be triggered") (@($failedActions | ForEach-Object { (js $_ 'Name') + ': ' + (Short (js $_ 'Error') 120) }) -join ' | ') 'The client is not accepting actions: repair the SCCM client (ccmrepair.exe or ccmsetup /forceinstall) and check WMI.'
    }
    switch ($result) {
        'Succeeded' {
            Add-Finding 'OK' 'Forced check-in' ('Forced check-in: update scan succeeded at ' + (Fmt (jt $P 'ScanTime'))) 'Right now the client can get policy and scan against the software update point, so the scan path is working.' 'If updates still are not installing, look at deployments, maintenance windows, restarts and install errors below.'
        }
        'Failed' {
            $codes = @(jae $P 'ScanErrorCodes')
            $codeText = @($codes | ForEach-Object { $t = Get-ErrorText $_; if ($t) { $t } else { $_ } }) -join ' | '
            Add-Finding 'High' 'Forced check-in' ('Forced check-in: update scan FAILED' + $(if ($codes.Count) { " ($($codes -join ', '))" } else { '' })) ($codeText + ' | ' + (Short (js $P 'ScanMessage') 250)) (Get-FixForCodes $codes)
        }
        default {
            Add-Finding 'High' 'Forced check-in' "Forced check-in: no update scan result within $mins minutes" "The Software Updates Scan Cycle was triggered but WUAHandler.log/ScanAgent.log recorded no completed or failed scan. The client is stuck (waiting on policy, the SUP location, or a hung Windows Update Agent)." 'Check LocationServices.log for the SUP, restart the Windows Update service and CcmExec, then trigger the scan again; if it still hangs, reset Windows Update components.'
        }
    }
    $pErr = @(jae $P 'PolicyErrors')
    if ($pErr.Count -gt 0) { Add-Finding 'High' 'Forced check-in' 'Forced check-in: policy retrieval errors' (@($pErr | ForEach-Object { Short $_ 160 }) -join ' | ') $SignatureFixes['POLICY'] }
    elseif (-not (jb $P 'PolicyActivity')) { Add-Finding 'Medium' 'Forced check-in' 'Forced check-in: no machine policy activity was logged' 'PolicyAgent.log showed nothing after Machine Policy Retrieval was triggered.' 'Check CcmMessaging.log and LocationServices.log for management point communication.' }
    $cErr = @(jae $P 'CommErrors')
    if ($cErr.Count -gt 0) { Add-Finding 'High' 'Forced check-in' 'Forced check-in: communication errors with the management point' (@($cErr | ForEach-Object { Short $_ 160 }) -join ' | ') $SignatureFixes['MP_COMM'] }
    $after = ja $P 'SoftwareCenterAfter'
    if ($after.Count -gt 0) {
        $states = @($after | Group-Object { $n = Get-EvalStateName (ji $_ 'EvaluationState'); if ($n) { $n } else { '?' } } | ForEach-Object { "$($_.Name) $($_.Count)" }) -join ', '
        Add-Note ("After the forced check-in, Software Center lists " + (Plural $after.Count 'update') + ": $states.")
    }
    elseif ($result -eq 'Succeeded') { Add-Note ("After the forced check-in, Software Center lists no deployed updates; the client scan reports " + (js $P 'MissingAfter') + ' missing.') }
}

function Invoke-AnalyzeEvents {
    $C = $script:C; $X = $script:Ctx
    $evs = @(foreach ($e in (ja $C 'Events')) {
            $prov = js $e 'Provider'; if (-not $prov) { $prov = '' }
            $msg = js $e 'Message'; if (-not $msg) { $msg = '' }
            $id = ji $e 'Id'; if ($null -eq $id) { $id = 0 }
            $lvl = ji $e 'Level'; if ($null -eq $lvl) { $lvl = 4 }
            [pscustomobject]@{ Log = (js $e 'Log'); Provider = $prov; Message = $msg; Tag = (js $e 'Tag'); Id = $id; Level = $lvl; Time = (jt $e 'Time') }
        })
    if ($evs.Count -eq 0) { return }

    $wu20 = @($evs | Where-Object { $_.Provider -match 'WindowsUpdateClient' -and $_.Id -eq 20 })
    if ($wu20.Count -gt 0) {
        $allCodes = @($wu20 | ForEach-Object { Find-ErrorCodes $_.Message } | ForEach-Object { $_ })
        $codeText = @($allCodes | Group-Object | Sort-Object Count -Descending | Select-Object -First 5 | ForEach-Object { $t = Get-ErrorText $_.Name; if (-not $t) { $t = $_.Name }; "$t x$($_.Count)" }) -join ', '
        $latest = $wu20 | Sort-Object Time -Descending | Select-Object -First 1
        Add-Finding 'High' 'Event log' ((Plural $wu20.Count 'Windows Update installation failure') + ' (WindowsUpdateClient event 20)') ("Latest: " + (Short $latest.Message 250) + " | Codes: $codeText") (Get-FixForCodes $allCodes)
    }
    $wu31 = @($evs | Where-Object { $_.Provider -match 'WindowsUpdateClient' -and $_.Id -eq 31 }).Count
    if ($wu31 -gt 0) { Add-Finding 'Medium' 'Event log' ((Plural $wu31 'Windows Update download failure') + ' (event 31)') $null 'Check BITS, disk space, and DP/SUP reachability.' }

    $svcPattern = 'Windows Update|SMS Agent Host|Background Intelligent Transfer|Cryptographic Services|Windows Management Instrumentation|Windows Modules Installer|Windows Installer|Update Orchestrator'
    $scm = @($evs | Where-Object { $_.Provider -eq 'Service Control Manager' -and (@(7000, 7009, 7011, 7022, 7023, 7024, 7031, 7034) -contains $_.Id) -and $_.Message -match $svcPattern })
    if ($scm.Count -gt 0) {
        Add-Finding 'High' 'Event log' ((Plural $scm.Count 'service failure') + ' for update-related services') (@($scm | Sort-Object Time -Descending | Select-Object -First 5 | ForEach-Object { (Fmt $_.Time) + " $($_.Id): " + (Short $_.Message 140) }) -join ' | ') 'Investigate the crashing service (Application log for faulting module); repair WMI or the SCCM client if CcmExec/Winmgmt crash repeatedly.'
    }
    $disk = @($evs | Where-Object { ($_.Provider -eq 'disk' -and (@(7, 51, 153) -contains $_.Id)) -or ($_.Provider -match 'Ntfs' -and (@(55, 98, 140) -contains $_.Id)) })
    if ($disk.Count -gt 0) {
        Add-Finding 'High' 'Event log' (Plural $disk.Count 'disk or file system error') (Short ($disk | Sort-Object Time -Descending | Select-Object -First 1).Message 250) 'Check disk health (chkdsk /scan, SMART/vendor diagnostics). Failing storage causes servicing corruption.'
    }
    $crashes = @($evs | Where-Object { ($_.Id -eq 41 -and $_.Provider -match 'Kernel-Power') -or ($_.Id -eq 6008 -and $_.Provider -eq 'EventLog') }).Count
    if ($crashes -ge 3) { Add-Finding 'Medium' 'Event log' ((Plural $crashes 'unexpected shutdown') + " in $($X.Days) days") 'Power loss or crashes during servicing can leave updates half-installed.' 'Check power settings, BSOD dumps and hardware.' }
    if (@($evs | Where-Object { $_.Id -eq 5719 -and $_.Provider -match 'NETLOGON' }).Count -gt 0) { Add-Finding 'Medium' 'Event log' "Netlogon couldn't reach a domain controller (5719)" $null 'Check network, DNS and the secure channel (Test-ComputerSecureChannel).' }
    if (@($evs | Where-Object { $_.Provider -match 'Time-Service' -and $_.Level -le 3 }).Count -gt 0) { Add-Finding 'Low' 'Event log' 'Windows Time service warnings' $null 'w32tm /query /status; resync with the domain hierarchy.' }

    $blocked = @($evs | Where-Object { $_.Provider -match 'AppLocker' -and (@(8004, 8007) -contains $_.Id) })
    $audited = @($evs | Where-Object { $_.Provider -match 'AppLocker' -and (@(8003, 8006) -contains $_.Id) })
    if ($blocked.Count -gt 0) {
        $updRelated = @($blocked | Where-Object { $_.Message -match 'ccmcache|\\CCM\\|SoftwareDistribution|ccmsetup|\\Temp\\' }).Count
        $paths = @($blocked | ForEach-Object { $m = [regex]::Match($_.Message, '^(.*?) was (prevented|not allowed)'); if ($m.Success) { $m.Groups[1].Value } else { Short $_.Message 120 } } |
                Group-Object | Sort-Object Count -Descending | Select-Object -First 6 | ForEach-Object { "$($_.Name) x$($_.Count)" }) -join ' | '
        Add-Finding $(if ($updRelated -gt 0) { 'High' } else { 'Medium' }) 'AppLocker' ((Plural $blocked.Count 'file') + ' blocked by AppLocker' + $(if ($updRelated -gt 0) { " ($updRelated from SCCM/Windows Update paths)" } else { '' })) $paths $SignatureFixes['APPLOCKER']
    }
    if ($audited.Count -gt 0) { Add-Note ("AppLocker audit mode would have blocked " + (Plural $audited.Count 'file') + ' (events 8003/8006). Check these before enforcing.') }
    $msiFail = @($evs | Where-Object { $_.Provider -eq 'MsiInstaller' -and ($_.Id -eq 11708 -or ($_.Id -eq 1033 -and $_.Message -notmatch 'status:\s*0\b')) })
    if ($msiFail.Count -gt 0) { Add-Finding 'Medium' 'Event log' (Plural $msiFail.Count 'MSI install failure') (@($msiFail | Sort-Object Time -Descending | Select-Object -First 4 | ForEach-Object { Short $_.Message 160 }) -join ' | ') 'Check AppEnforce.log for the matching deployment and the MSI verbose log.' }
    $setupErr = @($evs | Where-Object { $_.Tag -eq 'Setup' -and $_.Level -le 2 })
    if ($setupErr.Count -gt 0) { Add-Finding 'Medium' 'Event log' ((Plural $setupErr.Count 'servicing error') + ' in the Setup log') (@($setupErr | Select-Object -First 4 | ForEach-Object { Short $_.Message 160 }) -join ' | ') 'Review CBS.log around these times; run DISM /RestoreHealth.' }

    foreach ($g in ($evs | Where-Object { $_.Level -ge 1 -and $_.Level -le 2 } | Group-Object { "$($_.Log)|$($_.Provider)|$($_.Id)" } | Sort-Object Count -Descending | Select-Object -First 25)) {
        $latest = $g.Group | Sort-Object Time -Descending | Select-Object -First 1
        [void]$script:R.EventGroups.Add([ordered]@{ Log = $latest.Log; Provider = $latest.Provider; Id = [string]$latest.Id; Count = [string]$g.Count; Last = (Fmt $latest.Time); Sample = (Short $latest.Message 220) })
    }
}

function Invoke-AnalyzeConnectivity {
    $C = $script:C; $X = $script:Ctx
    foreach ($t in (ja $C 'Network.Connectivity')) {
        $purpose = [string](js $t 'Purpose')
        if ($purpose -match 'informational') { continue }
        $hostName = js $t 'Host'; $port = js $t 'Port'; $http = js $t 'Http'; $err = js $t 'Error'
        $sevFail = $(if ($X.LikelyOffline) { 'Info' } else { 'High' })
        if (-not (jb $t 'DnsOk')) { Add-Finding $sevFail 'Connectivity' "Can't resolve $hostName ($purpose)" $err 'Check DNS suffix/servers, VPN, and that the name in policy is correct.' }
        elseif (-not (jb $t 'TcpOk')) { Add-Finding $sevFail 'Connectivity' "Can't connect to ${hostName}:$port ($purpose)" $err 'Check firewall rules (client and server), the IIS site on that port, and any proxy.' }
        elseif ($http -and ($http.StartsWith('ERR') -or $http -match 'HTTP [45]\d\d')) {
            $mp403 = ($purpose -match 'Management point' -and $http -match '403')
            $fix = $(if ($purpose -match 'WSUS|SUP') { 'HTTP 503 = WsusPool stopped; 404 = wrong port/vdir; 401/403 = permissions or proxy. Check IIS on the SUP.' } else { 'Check MP health (mpcontrol.log) and whether the MP requires HTTPS/client certificates.' })
            Add-Finding $(if ($mp403) { 'Info' } else { 'Medium' }) 'Connectivity' "$purpose answered $http" "${hostName}:$port" $fix
        }
    }
}

function Invoke-AnalyzeServer {
    $C = $script:C; $X = $script:Ctx
    if (-not $script:Sms) { Add-Note 'SCCM server comparison skipped (run with -SiteServer <SMS Provider> to compare with the site).'; return }
    $script:R.ServerName = $script:Sms.Server; $script:R.SiteCode = $script:Sms.SiteCode; $script:R.SiteVersion = $script:Sms.SiteVersion
    if (-not $script:Sms.Connected) {
        $script:R.ServerError = $script:Sms.Error
        Add-Finding 'Medium' 'SCCM server' "Could not query the SMS Provider $($script:Sms.Server)" $script:Sms.Error 'Run the analyzer where the SCCM console works, or open one path from this PC to the site server: TCP 135 + dynamic RPC (DCOM), TCP 5985 (WinRM: Enable-PSRemoting on the site server) or TCP 443 (AdminService). Force one with -SccmConnection; pass -Credential for another account.'
        return
    }
    $name = $script:R.ComputerName
    $v = Get-SmsDeviceView $name $script:R.CuPattern $script:R.LatestKb
    $script:R.Server = $v
    if ($v.Error) { Add-Finding 'Medium' 'SCCM server' 'Part of the SMS Provider query failed' $v.Error 'Results below may be partial.' }
    if ($v.Records.Count -eq 0) {
        Add-Finding 'Critical' 'SCCM server' "Device $name was not found in SCCM" 'No SMS_R_System record. The client has never registered, was deleted, or is reporting under another name.' 'Check ClientIDManagerStartup.log and LocationServices.log on the client; verify discovery; reinstall the client if needed.'
        return
    }
    if ($v.Records.Count -gt 1) {
        Add-Finding 'High' 'SCCM server' ((Plural $v.Records.Count 'SCCM record') + " exist for $name") (@($v.Records | ForEach-Object { "ResourceId $($_.ResourceId) client=$($_.Client) obsolete=$($_.Obsolete) GUID $($_.SMSUniqueIdentifier)" }) -join ' | ') 'Delete the obsolete/duplicate records. If several are active, the image may share an SMS GUID: run ccmsetup /forceinstall or delete SMSCFG.INI and the SMS certificates, then restart CcmExec.'
    }
    $clientGuid = js $C 'Sccm.ClientId'
    if ($clientGuid -and $v.SmsGuid -and $clientGuid -ne $v.SmsGuid) {
        Add-Finding 'High' 'SCCM server' "SCCM record GUID doesn't match the client's GUID" "Client: $clientGuid / Site: $($v.SmsGuid). The device's state messages and inventory land on another record (or nowhere)." 'Delete the stale record and trigger a Discovery Data Collection Cycle on the client; if the client GUID keeps changing, reinstall the client.'
    }
    if ($v.Combined) {
        $cv = $v.Combined
        if ($cv.IsObsolete -eq 'True' -or $cv.IsObsolete -eq '1') { Add-Finding 'High' 'SCCM server' 'Device record is marked obsolete' $null 'Delete the obsolete record; the active record should be recreated by the client.' }
        if ($cv.IsBlocked -eq 'True' -or $cv.IsBlocked -eq '1') { Add-Finding 'High' 'SCCM server' 'Device is blocked in SCCM' $null 'Unblock the device in the console.' }
        if ($cv.IsApproved -eq '0') { Add-Finding 'High' 'SCCM server' 'Client is not approved' $null "Approve the client in the console (or adjust the site's approval setting)." }
        if ($cv.ClientActiveStatus -eq '0') { Add-Finding 'High' 'SCCM server' 'Site reports the client as inactive' "Client activity: last active $($cv.LastActiveTime), last policy request $($cv.LastPolicyRequest)." "Client isn't talking to the MP: see client MP communication findings." }
        $lp = ConvertTo-DateValue $cv.LastPolicyRequest
        if ($lp -and ((Get-Date) - $lp).TotalDays -gt 7) { Add-Finding 'High' 'SCCM server' ("Site hasn't received a policy request from this device in " + [int]((Get-Date) - $lp).TotalDays + ' days') "Last policy request $(Fmt $lp) via $($cv.LastMPServerName)." 'Check client-to-MP communication (CcmMessaging.log, LocationServices.log) and whether the device is online.' }
        $hw = ConvertTo-DateValue $cv.LastHardwareScan
        if ($hw -and ((Get-Date) - $hw).TotalDays -gt 14) { Add-Finding 'Medium' 'SCCM server' ("Last hardware inventory received " + [int]((Get-Date) - $hw).TotalDays + ' days ago') $null 'Inventory and state messages share the same path to the MP; check MP communication.' }
    }
    $clientVer = js $C 'Sccm.ClientVersion'
    if ($clientVer -and $script:Sms.SiteVersion) {
        $cvv = ConvertTo-Ver $clientVer; $sv = ConvertTo-Ver $script:Sms.SiteVersion
        if ($cvv -and $sv -and $cvv.Build -lt $sv.Build) {
            Add-UpdateRow 'ConfigMgr client' $clientVer "site $($script:Sms.SiteVersion)" 'Older than site' 'Upgrade the client (automatic client upgrade or client push)' 'Medium'
            Add-Finding 'Medium' 'SCCM client' "ConfigMgr client $clientVer is older than the site ($($script:Sms.SiteVersion))" $null 'Enable automatic client upgrade in Hierarchy Settings or push the client.'
        }
        else { Add-UpdateRow 'ConfigMgr client' $clientVer "site $($script:Sms.SiteVersion)" 'Current' 'None' 'OK' }
    }
    $suppress = @($v.Deployments | Where-Object { $_.Purpose -eq 'Required' -and $_.SuppressReboot -and $_.SuppressReboot -ne '0' })
    if ($suppress.Count -gt 0 -and (jb $C 'PendingReboot.Any')) {
        Add-Finding 'High' 'Restart' 'A restart is pending and the update deployment suppresses restarts' ("Deployments with restart suppression (SuppressReboot = 1 workstations, 2 servers, 3 both): " + (@($suppress | Select-Object -First 4 | ForEach-Object { "$($_.Name) [$($_.SuppressReboot)]" }) -join ', ') + '. Installed updates stay pending until someone restarts the device, and later updates queue behind them.') 'Schedule restarts (maintenance window + allow restart outside it, an orchestration group, or a restart task) for this collection.'
    }
    if ($v.Deployments.Count -eq 0) { Add-Finding 'High' 'SCCM server' 'No software update deployments target any collection this device is in' ("Device is in " + (Plural $v.Collections.Count 'collection') + '.') 'Add the device to a collection that receives your monthly SUG/ADR deployment.' }
    if (-not $v.LastStatusCheck) { Add-Finding 'High' 'SCCM server' 'Site has no update compliance data for this device' 'SMS_UpdateComplianceStatus has no rows: the client has never sent scan results (state messages).' "Fix the client scan first; then run 'Software Updates Scan Cycle' and check StateMessage.log." }
    elseif (((Get-Date) - $v.LastStatusCheck).TotalDays -gt 7) { Add-Finding 'High' 'SCCM server' ("Site's latest update scan result from this device is " + [int]((Get-Date) - $v.LastStatusCheck).TotalDays + ' days old') "Last status check $(Fmt $v.LastStatusCheck)." "The client isn't scanning or isn't delivering state messages; see client scan findings." }

    $deployedMissing = @($v.Required | Where-Object { $_.DeployedToDevice -and -not $_.IsExpired })
    $notDeployed = @($v.Required | Where-Object { -not $_.DeployedToDevice -and -not $_.IsExpired -and -not $_.IsSuperseded })
    if ($deployedMissing.Count -gt 0) {
        $detail = @($deployedMissing | Select-Object -First 10 | ForEach-Object { $e = ''; if ($_.LastError) { $t = Get-ErrorText $_.LastError; if (-not $t) { $t = $_.LastError }; $e = " ($t)" }; "KB$($_.Article) " + (Short $_.Title 70) + $e }) -join ' | '
        Add-Finding 'High' 'SCCM server' ((Plural $deployedMissing.Count 'deployed update') + ' required but not installed (site view)') $detail 'These are deployed to the device, so this is a client-side install problem: work through the client findings (scan, content, maintenance window, restart, install errors).'
    }
    if ($notDeployed.Count -gt 0) {
        Add-Finding 'Medium' 'SCCM server' ((Plural $notDeployed.Count 'required update') + ' not deployed to this device') (@($notDeployed | Select-Object -First 10 | ForEach-Object { "KB$($_.Article) " + (Short $_.Title 70) }) -join ' | ') "Add them to a software update group deployed to one of this device's collections (or adjust the ADR criteria)."
    }
    if ($script:R.LatestKb) {
        $kb = $script:R.LatestKb
        $inCat = @($v.LatestMicrosoftKbInCatalog)
        if ($inCat.Count -eq 0 -or $null -eq $inCat[0]) {
            $pat = $(if ($script:R.CuPattern) { $script:R.CuPattern } else { 'this OS' })
            Add-Finding 'High' 'SCCM server' "Latest Microsoft cumulative update $kb is not in the SCCM catalog for $pat" "The SUP hasn't synchronized it, or the product/classification isn't selected." "Check SUP sync (wsyncmgr.log, WCM.log), that the OS product (e.g. 'Windows 11') and 'Security Updates' classification are selected, and run a sync."
        }
        else {
            $e = $inCat[0]
            if (-not $e.IsDeployed) { Add-Finding 'High' 'SCCM server' "$kb is in SCCM but not deployed anywhere" $e.Title 'Add it to the monthly SUG / check that the ADR ran and its criteria match.' }
            elseif (-not $e.DeployedToDevice) { Add-Finding 'High' 'SCCM server' "$kb is deployed, but not to any collection containing this device" $e.Title "Check which collection the deployment targets and the device's membership." }
            else { Add-Note "$kb is deployed to this device ($($e.Title))." }
        }
    }
    if ($v.MaintenanceWindows.Count -gt 0) {
        $applicable = @($v.MaintenanceWindows | Where-Object { ($_.TypeId -eq '1' -or $_.TypeId -eq '4') -and $_.Enabled -ne 'False' }).Count -gt 0
        if (-not $applicable) {
            Add-Finding 'Medium' 'Maintenance windows' "Device's collections have maintenance windows, but none for all deployments or software updates" (@($v.MaintenanceWindows | Select-Object -First 6 | ForEach-Object { "$($_.Collection): $($_.Name) ($($_.Type))" }) -join ' | ') "Add a 'Software updates' or 'All deployments' maintenance window, or allow the deployment to install outside maintenance windows."
        }
    }
}

function Invoke-AnalyzeWsus {
    $C = $script:C
    if (-not $WsusServer) { return }
    $res = Get-WsusDevice $WsusServer $WsusPort ([bool]$WsusSsl) (js $C 'System.Fqdn') $script:R.ComputerName
    $script:R.Wsus = $res.Data; $script:R.WsusError = $res.Error
    if ($res.Error) { Add-Finding 'Info' 'WSUS' 'WSUS check not available' $res.Error $null; return }
    $w = $res.Data
    if ($w.Found -ne 'True') { Add-Finding 'Medium' 'WSUS' "Device not found in WSUS $WsusServer" 'WSUS creates the computer object the first time the device scans successfully.' 'Fix the client scan (see SCCM client findings).'; return }
    $last = ConvertTo-DateValue $w.LastReportedStatusTime
    if ($last -and ((Get-Date) - $last).TotalDays -gt 7) { Add-Finding 'High' 'WSUS' ("Device last reported to WSUS " + [int]((Get-Date) - $last).TotalDays + ' days ago') "Last reported $(Fmt $last)." "The WUA scan isn't completing; see scan failures." }
    if ($w.FailedCount -and $w.FailedCount -ne '0') { Add-Finding 'Medium' 'WSUS' "WSUS reports $($w.FailedCount) failed update(s) for this device" $null 'Compare with the Windows Update history failures above.' }
}

function Invoke-BuildMissing {
    $C = $script:C
    $map = [ordered]@{}
    $addRow = {
        param($kb, $title, $source, $severity, $extra)
        $key = $(if ($kb) { $kb } elseif ($title) { $title } else { '?' })
        if (-not $map.Contains($key)) { $map[$key] = [ordered]@{ KB = $kb; Title = $title; Sources = $source; Severity = $severity; Notes = $extra } }
        else {
            $row = $map[$key]
            if ($row.Sources -notlike "*$source*") { $row.Sources = "$($row.Sources); $source" }
            if (-not $row.Severity) { $row.Severity = $severity }
            if ($extra) { $row.Notes = $(if ($row.Notes) { "$($row.Notes); $extra" } else { $extra }) }
        }
    }
    $mode = js $C 'WindowsUpdate.Scan.Mode'
    foreach ($m in (ja $C 'WindowsUpdate.Scan.Missing')) { & $addRow (js $m 'KB') (js $m 'Title') "WUA scan ($mode)" (js $m 'Severity') $null }
    foreach ($s in (ja $C 'Sccm.UpdateStatus')) {
        if ((js $s 'Status') -ne 'Missing') { continue }
        $art = js $s 'Article'
        & $addRow $(if ($art) { "KB$art" } else { $null }) (js $s 'Title') 'SCCM client scan' $null $null
    }
    foreach ($u in (ja $C 'Sccm.SoftwareCenterUpdates')) {
        $es = ji $u 'EvaluationState'
        if ($es -eq 12) { continue }
        $art = js $u 'ArticleID'
        $dl = jt $u 'Deadline'
        & $addRow $(if ($art) { "KB$art" } else { $null }) (js $u 'Name') 'Software Center' $null ("State " + (Get-EvalStateName $es) + $(if ($dl) { ", deadline $(Fmt $dl)" } else { '' }))
    }
    if ($script:R.Server) {
        foreach ($su in $script:R.Server.Required) { & $addRow "KB$($su.Article)" $su.Title 'SCCM site (required)' $null $(if ($su.DeployedToDevice) { 'deployed to device' } else { 'NOT deployed to device' }) }
    }
    foreach ($row in ($map.Values | Sort-Object { if ($_.KB) { $_.KB } else { 'zzz' } })) { [void]$script:R.Missing.Add($row) }
}

function Invoke-BuildRecentInstalls {
    $C = $script:C; $X = $script:Ctx
    $start = $X.RefNow.AddDays(-$X.Days)
    $list = New-Object System.Collections.Generic.List[object]
    foreach ($h in (ja $C 'WindowsUpdate.History')) {
        $d = jt $h 'Date'
        if (-not $d -or $d -lt $start) { continue }
        $client = [string](js $h 'ClientApplicationID')
        $via = $(if ($client -eq 'CcmExec') { 'SCCM / Software Center (WUA)' } else { 'Windows Update Agent (' + $(if ($client) { $client } else { '?' }) + ')' })
        $res = js $h 'Result'
        $list.Add([pscustomobject]@{ Sort = $d; Row = [ordered]@{ Time = (Fmt $d); Item = (js $h 'Title'); Result = $res; Source = $via; Error = $(if ($res -eq 'Succeeded') { $null } else { Get-ErrorText (js $h 'HResult') }) } })
    }
    foreach ($a in (ja $C 'Sccm.Applications')) {
        $d = jt $a 'LastInstallTime'
        if (-not $d -or $d -lt $start) { continue }
        $list.Add([pscustomobject]@{ Sort = $d; Row = [ordered]@{ Time = (Fmt $d); Item = ((js $a 'Name') + ' ' + (js $a 'SoftwareVersion')).Trim(); Result = (js $a 'InstallState'); Source = 'Software Center application'; Error = (Get-ErrorText (js $a 'ErrorCode')) } })
    }
    foreach ($e in (ja $C 'Events')) {
        $tag = js $e 'Tag'; $id = ji $e 'Id'; $msg = [string](js $e 'Message'); $d = jt $e 'Time'
        if (-not $d) { continue }
        if ($tag -eq 'MSI' -and (@(1033, 11707, 11708) -contains $id)) {
            $res = $(if ($id -eq 11708) { 'Failed' } elseif ($id -eq 11707) { 'Succeeded' } elseif ($msg -match 'status:\s*0\b') { 'Succeeded' } else { 'See message' })
            $list.Add([pscustomobject]@{ Sort = $d; Row = [ordered]@{ Time = (Fmt $d); Item = (Short $msg 160); Result = $res; Source = 'MSI (Application log)'; Error = $null } })
        }
        elseif ($tag -eq 'Setup') {
            $m = [regex]::Match($msg, 'Package (\S+) was successfully changed to the (\w+) state', 'IgnoreCase')
            if ($m.Success) { $list.Add([pscustomobject]@{ Sort = $d; Row = [ordered]@{ Time = (Fmt $d); Item = $m.Groups[1].Value; Result = $m.Groups[2].Value; Source = 'Servicing (Setup log)'; Error = $null } }) }
            elseif ((ji $e 'Level') -le 2) {
                $errText = @(Find-ErrorCodes $msg | ForEach-Object { Get-ErrorText $_ }) -join ', '
                $list.Add([pscustomobject]@{ Sort = $d; Row = [ordered]@{ Time = (Fmt $d); Item = (Short $msg 160); Result = 'Error'; Source = 'Servicing (Setup log)'; Error = $errText } })
            }
        }
    }
    foreach ($x in ($list | Sort-Object Sort -Descending | Select-Object -First 300)) { [void]$script:R.RecentInstalls.Add($x.Row) }
}

# Root-cause rules, in causal order: an earlier cause usually explains the later symptoms.
$DiagnosisRules = @(
    @{ Key = 'CLIENT'; Cause = 'The SCCM client is missing or broken'
       Match = 'ConfigMgr client is not installed|CCM WMI namespace|SMS Agent Host \(CcmExec\) is|not assigned to a site|Software Updates are disabled in client settings|CCMEval health check|WMI repository|client action.* couldn.t be triggered|client certificate expired' }
    @{ Key = 'SITE'; Cause = 'A problem on the SCCM servers (site, software update point or management point) is affecting this device'
       Match = '^On the SCCM servers:' }
    @{ Key = 'COMM'; Cause = "The device can't talk to SCCM (management point, registration or certificates)"
       Match = "Can't resolve|Can't connect to|management point|certificate or PKI|registration|was not found in SCCM|client as inactive|policy request|GUID doesn't match|policy retrieval errors|no machine policy activity" }
    @{ Key = 'SCAN'; Cause = "The device can't complete a software update scan against the SUP"
       Match = 'scan FAILED|no update scan result|update scan failures|No successful software update scan|Last successful update scan was|Group Policy is overriding|WSUS server in policy differs|WSUS policy \(WUServer|Registry\.pol|could not set the WSUS|no software update point|instead of WSUS|no update compliance data|scan result from this device' }
    @{ Key = 'DEPLOY'; Cause = "The updates it needs aren't deployed to it"
       Match = 'not deployed|No software update deployments|not in the SCCM catalog|but none are deployed to it' }
    @{ Key = 'MW'; Cause = 'Installs are waiting for a maintenance window that is missing, too short or never reached'
       Match = 'maintenance window|max run time' }
    @{ Key = 'REBOOT'; Cause = "A restart is pending and isn't happening"
       Match = 'Restart pending|restart is pending|restart deadline|Fast Startup|hasn''t restarted|waiting for a restart|Restart suppressed|suppresses restarts|blocked or delayed a shutdown|Updates waiting on a restart' }
    @{ Key = 'DISK'; Cause = 'Not enough disk space (system drive, SCCM cache or EFI/Recovery partition)'
       Match = 'GB free on|partition has only|ccmcache is only|disk or cache space|SoftwareDistribution folder is' }
    @{ Key = 'BUSY'; Cause = 'Another installation or a stuck installer is blocking updates'
       Match = 'installer has been running|Windows Installer was busy|Another installation was in progress|servicing operations are pending' }
    @{ Key = 'INSTALL'; Cause = 'Updates are deployed but fail to install'
       Match = 'install failure|installation failure|error state in Software Center|Component store corruption|servicing \(CBS\) error|MSI install failure|Update installation failures|required but not installed' }
    @{ Key = 'POLICY'; Cause = 'Local policy or security software is blocking updates'
       Match = 'AppLocker|Installer blocked by policy|\) is disabled|paused in Settings|deferral policies' }
)

function Get-RepairPlanText([string]$Name) {
    switch ($Name) {
        'WindowsUpdate' { 'Stops the update services, renames SoftwareDistribution and catroot2, replaces a corrupt Registry.pol, re-enables disabled services, starts them and triggers an SCCM scan' }
        'SccmClient' { 'Checks/salvages WMI, clears unused ccmcache content, runs CcmEval, restarts CcmExec, requests full policy and triggers policy, scan and evaluation' }
        'Servicing' { 'Frees disk space (component cleanup, Delivery Optimization cache, old temp files), then DISM /RestoreHealth and sfc /scannow (15-60 min)' }
        'RestartBlockers' { 'Turns off Fast Startup and lists anything else blocking a restart' }
        'DotNet' { 'Uninstalls the .NET runtimes/SDKs marked safe to remove in the .NET removal section, after re-checking none is in use' }
        default { $Name }
    }
}

function Invoke-BuildRecommendedFixes {
    # Maps the diagnosis to the repairs in Repair\Invoke-UpdateHealthRepair.ps1 (-Fix <name>).
    $X = $script:Ctx; $C = $script:C
    $keys = @($script:R.Diagnosis | ForEach-Object { $_.Key })
    $titles = @($script:R.Findings | Where-Object { @('Critical', 'High', 'Medium') -contains $_.Severity } | ForEach-Object { $_.Title })
    $has = { param([string]$re) (@($titles | Where-Object { $_ -match $re }).Count -gt 0) }
    $list = $script:R.RecommendedFixes
    $add = { param([string]$n, [string]$why) if (-not @($list | Where-Object { $_.Name -eq $n }).Count) { [void]$list.Add([pscustomobject]@{ Name = $n; Reason = $why }) } }
    if (& $has 'Fast Startup') { & $add 'RestartBlockers' 'Fast Startup is on, so "Shut down" never finishes pending updates' }
    if ($keys -contains 'SCAN' -or (& $has 'Registry\.pol|SoftwareDistribution folder is|Windows Update service|wuauserv|BITS')) {
        & $add 'WindowsUpdate' $(if (& $has 'Registry\.pol') { 'the local Group Policy file is corrupt or overriding the WSUS settings' } elseif ($keys -contains 'SCAN') { 'update scans are failing or not completing' } else { 'a Windows Update component is stopped, disabled or oversized' })
    }
    if ($X.SccmInstalled -and ($keys -contains 'CLIENT' -or $keys -contains 'SCAN' -or (& $has 'policy (request|retrieval)|registration|GUID doesn.t match|ccmcache is only|no machine policy activity'))) {
        & $add 'SccmClient' $(if ($keys -contains 'CLIENT') { 'the SCCM client is unhealthy' } else { 'refresh the client cache, policy and scan after the other fixes' })
    }
    if (($keys -contains 'INSTALL' -and (& $has 'Component store corruption|servicing \(CBS\) error|0x800f')) -or $keys -contains 'DISK') {
        & $add 'Servicing' $(if ($keys -contains 'DISK') { 'low disk space; also repairs the component store' } else { 'servicing (component store) errors are failing installs' })
    }
    if ($script:R.DotNetDeps) {
        $dn = @($script:R.DotNetDeps.Items | Where-Object { $_.Removable -and ($_.Eol -or $_.Superseded) -and $_.Recommendation -notmatch '^(Keep|Optional)' })
        if ($dn.Count) { & $add 'DotNet' ((Plural $dn.Count '.NET install') + ' out of support or superseded and not used by anything found') }
    }
    $script:R.RestartFirst = (jb $C 'PendingReboot.Any')
}

function Invoke-BuildDiagnosis {
    $diag = New-Object System.Collections.ArrayList
    $relevant = @($script:R.Findings | Where-Object { @('Critical', 'High', 'Medium') -contains $_.Severity })
    foreach ($rule in $DiagnosisRules) {
        # Server-side problems only count toward the SITE cause, not the device-side ones.
        $hits = @($relevant | Where-Object { $_.Title -match $rule.Match -and ($rule.Key -eq 'SITE' -or $_.Area -ne 'SCCM servers') })
        if ($hits.Count -eq 0) { continue }
        $worst = $hits | Sort-Object { Get-SevRank $_.Severity } | Select-Object -First 1
        [void]$diag.Add([pscustomobject]@{
                Key = $rule.Key; Severity = $worst.Severity; Cause = $rule.Cause
                Evidence = (@($hits | Sort-Object { Get-SevRank $_.Severity } | Select-Object -First 4 | ForEach-Object { $_.Title }) -join ' | ')
                Action = $worst.Fix
            })
    }
    $winRow = $script:R.Updates | Where-Object { $_.Component -like '*cumulative update' } | Select-Object -First 1
    $behind = ($winRow -and $winRow.Status -match 'behind')
    if ($diag.Count -eq 0) {
        if ($behind) {
            [void]$diag.Add([pscustomobject]@{ Key = 'UNKNOWN'; Severity = 'Medium'; Cause = 'Behind on updates, but no blocker was found'
                    Evidence = "$($winRow.Component): $($winRow.Status); latest $($winRow.Latest)"
                    Action = 'Likely deployment timing: check the deployment deadline/available time and that the device is on during the maintenance window. Re-run the collector after the next deadline.' })
        }
        elseif ($winRow -and $winRow.Status -eq 'Current') {
            [void]$diag.Add([pscustomobject]@{ Key = 'OK'; Severity = 'OK'; Cause = 'Up to date; no update blockers found'; Evidence = "$($winRow.Component): $($winRow.Installed)"; Action = $null })
        }
    }
    foreach ($d in $diag) { [void]$script:R.Diagnosis.Add($d) }
}

function Invoke-Analysis($Data) {
    $script:C = $Data
    $script:R = [pscustomobject]@{
        ComputerName = $null; BundlePath = $null; ReportPath = $null; CollectedAt = $null
        Findings = (New-Object System.Collections.ArrayList); Updates = (New-Object System.Collections.ArrayList)
        Missing = (New-Object System.Collections.ArrayList); RecentInstalls = (New-Object System.Collections.ArrayList)
        EventGroups = (New-Object System.Collections.ArrayList); Notes = (New-Object System.Collections.ArrayList)
        Server = $null; ServerName = $null; ServerError = $null; SiteCode = $null; SiteVersion = $null
        Wsus = $null; WsusError = $null; LatestKb = $null; CuPattern = $null; MonthsBehind = 0
        Diagnosis = (New-Object System.Collections.ArrayList)
        DotNetDeps = $null; DotNetVerdicts = $null
        RecommendedFixes = (New-Object System.Collections.ArrayList); RestartFirst = $false
    }
    $name = js $Data 'System.ComputerName'; if (-not $name) { $name = js $Data 'Meta.ComputerName' }
    $script:R.ComputerName = $name
    $script:R.CollectedAt = jt $Data 'Meta.CollectedAtLocal'
    $refNow = $script:R.CollectedAt; if (-not $refNow) { $refNow = Get-Date }
    $days = ji $Data 'Meta.DaysBack'; if (-not $days) { $days = 30 }
    $build = ji $Data 'System.CurrentBuild'; if ($null -eq $build) { $build = 0 }
    $ubr = ji $Data 'System.UBR'; if ($null -eq $ubr) { $ubr = 0 }
    $disp = js $Data 'System.DisplayVersion'; if (-not $disp) { $disp = js $Data 'System.ReleaseId' }
    $edition = js $Data 'System.EditionID'; if (-not $edition) { $edition = '' }
    $arch = js $Data 'System.UpdateArch'; if (-not $arch) { $arch = 'x64' }
    $isServer = (([string](js $Data 'System.InstallationType')) -match 'Server') -or ($edition -match '^Server')
    $script:Ctx = [pscustomobject]@{
        RefNow = $refNow; Days = $days; Build = $build; Ubr = $ubr; Disp = $disp; Edition = $edition; Arch = $arch; IsServer = $isServer
        SccmInstalled = (jb $Data 'Sccm.Installed'); LikelyOffline = (jb $Data 'Meta.LikelyOffline')
    }

    Invoke-Step 'Collection' { Invoke-AnalyzeMeta }
    Invoke-Step 'Windows' { Invoke-AnalyzeWindows }
    Invoke-Step '.NET dependencies' { Invoke-AnalyzeDotNetDependencies }
    Invoke-Step '.NET' { Invoke-AnalyzeDotNet }
    Invoke-Step 'Windows Update' { Invoke-AnalyzeWindowsUpdate }
    Invoke-Step 'SCCM client' { Invoke-AnalyzeSccmClient }
    Invoke-Step 'Deeper diagnostics' { Invoke-AnalyzeDiagnostics }
    Invoke-Step 'Forced check-in' { Invoke-AnalyzeProbe }
    Invoke-Step 'Event logs' { Invoke-AnalyzeEvents }
    Invoke-Step 'Connectivity' { Invoke-AnalyzeConnectivity }
    Invoke-Step 'SCCM server' { Invoke-AnalyzeServer }
    Invoke-Step 'SCCM servers health' { Invoke-AnalyzeSiteInfra }
    Invoke-Step 'WSUS' { Invoke-AnalyzeWsus }
    Invoke-Step 'Missing updates' { Invoke-BuildMissing }
    Invoke-Step 'Recent installs' { Invoke-BuildRecentInstalls }

    if (@($script:R.Findings | Where-Object { (Get-SevRank $_.Severity) -le 1 }).Count -eq 0) {
        Add-Finding 'OK' 'Summary' 'No critical or high-severity problems found' 'Review medium/low findings below.' $null
    }
    Invoke-Step 'Diagnosis' { Invoke-BuildDiagnosis }
    Invoke-Step 'Recommended repairs' { Invoke-BuildRecommendedFixes }
    $sorted = @($script:R.Findings | Sort-Object @{ Expression = { Get-SevRank $_.Severity } }, @{ Expression = { $_.Area } })
    $script:R.Findings.Clear()
    foreach ($f in $sorted) { [void]$script:R.Findings.Add($f) }
    return $script:R
}

function Get-SevCount($Result, [string]$Sev) { return @($Result.Findings | Where-Object { $_.Severity -eq $Sev }).Count }

#endregion

#region HTML report -------------------------------------------------------------------------

$Css = @'
:root{--bg:#f6f7f9;--card:#fff;--ink:#1d2430;--muted:#5d6b7e;--line:#e3e7ee;--crit:#b3261e;--high:#d9480f;--med:#b7791f;--low:#2b6cb0;--info:#5d6b7e;--ok:#2f855a}
*{box-sizing:border-box}body{margin:0;font:14px/1.45 'Segoe UI',system-ui,sans-serif;background:var(--bg);color:var(--ink)}
header{background:#1f2a3a;color:#fff;padding:20px 28px}header h1{margin:0 0 4px;font-size:22px;font-weight:600}header .sub{color:#c9d3e0;font-size:13px}
main{padding:20px 28px;max-width:1500px}section{background:var(--card);border:1px solid var(--line);border-radius:8px;padding:16px 18px;margin:0 0 18px}
h2{font-size:17px;margin:0 0 12px}h3{font-size:14px;margin:16px 0 8px;color:var(--muted);text-transform:uppercase;letter-spacing:.04em}
table{border-collapse:collapse;width:100%;font-size:13px}th,td{text-align:left;vertical-align:top;padding:6px 8px;border-bottom:1px solid var(--line)}
th{background:#f0f3f7;font-weight:600;position:sticky;top:0}tr:hover td{background:#fafbfc}td.k{width:260px;color:var(--muted)}
.b{display:inline-block;min-width:64px;text-align:center;padding:2px 8px;border-radius:10px;font-size:12px;font-weight:600;color:#fff}
.Critical{background:var(--crit)}.High{background:var(--high)}.Medium{background:var(--med)}.Low{background:var(--low)}.Info{background:var(--info)}.OK{background:var(--ok)}
.chips{display:flex;gap:10px;flex-wrap:wrap;margin-top:12px}.chip{background:rgba(255,255,255,.1);border-radius:6px;padding:6px 12px;font-size:13px}.chip b{font-size:18px;margin-right:6px}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(420px,1fr));gap:18px}
details{margin:6px 0}summary{cursor:pointer;color:#2b5797;font-weight:600}code,.mono{font-family:Consolas,monospace;font-size:12px}
.muted{color:var(--muted)}.fix{color:#22543d}.small{font-size:12px}ul{margin:4px 0 4px 18px;padding:0}
nav{font-size:13px;margin:0 0 16px}nav a{margin-right:14px;color:#2b5797;text-decoration:none}
pre{white-space:pre-wrap;background:#f0f3f7;border:1px solid var(--line);border-radius:6px;padding:8px 10px}
@media print{nav{display:none}th{position:static}section{break-inside:avoid}}
'@

function Enc($s) { if ($null -eq $s) { return '' }; return [System.Net.WebUtility]::HtmlEncode([string]$s) }
function Badge([string]$sev) { $s = Get-SevName $sev; return "<span class=`"b $s`">$s</span>" }
function W([string]$s) { [void]$script:SB.Append($s) }
function New-RowList { return ,(New-Object System.Collections.Generic.List[object]) }

function Write-Table([string[]]$Headers, $Rows, [string]$Empty) {
    if ($null -eq $Rows -or $Rows.Count -eq 0) { if ($Empty) { W ('<p class="muted">' + (Enc $Empty) + '</p>') }; return }
    W '<table><thead><tr>'
    foreach ($h in $Headers) { W ('<th>' + (Enc $h) + '</th>') }
    W '</tr></thead><tbody>'
    foreach ($row in $Rows) {
        W '<tr>'
        foreach ($cell in $row) { W ('<td>' + [string]$cell + '</td>') }
        W '</tr>'
    }
    W '</tbody></table>'
}

function Write-KV($Pairs) {
    W '<table><tbody>'
    foreach ($p in $Pairs) {
        if ($null -eq $p[1]) { continue }
        W ('<tr><td class="k">' + (Enc $p[0]) + '</td><td>' + (Enc $p[1]) + '</td></tr>')
    }
    W '</tbody></table>'
}

function Write-DictTable($Dict, [string]$Empty) {
    if ($null -eq $Dict -or $Dict.Count -eq 0) { W ('<p class="muted">' + (Enc $Empty) + '</p>'); return }
    $pairs = New-RowList
    foreach ($k in $Dict.Keys) { $pairs.Add(@($k, [Convert]::ToString($Dict[$k], $Inv))) }
    Write-KV $pairs
}

function YesNo($b) { if ($b) { return 'Yes' } else { return 'No' } }

function Build-Report($Res) {
    $C = $script:C
    $script:SB = New-Object System.Text.StringBuilder(262144)
    $title = "Update Health Report - $($Res.ComputerName)"
    W '<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">'
    W ('<title>' + (Enc $title) + '</title><style>' + $Css + '</style></head><body>')
    W ('<header><h1>' + (Enc $title) + '</h1><div class="sub">')
    W (Enc ((js $C 'System.OSCaption') + ' ' + (js $C 'System.DisplayVersion') + ' - build ' + (js $C 'System.FullBuild') + ' - ' + (js $C 'System.UpdateArch')))
    W (' &middot; Collected ' + (Enc (Fmt $Res.CollectedAt)) + ' &middot; Analyzed ' + (Enc (Fmt (Get-Date))))
    W '</div><div class="chips">'
    foreach ($s in @('Critical', 'High', 'Medium', 'Low', 'Info')) { W ("<div class=`"chip`"><b>$(Get-SevCount $Res $s)</b>$s</div>") }
    W '</div></header><main>'
    W '<nav><a href="#diagnosis">Diagnosis</a><a href="#probe">Forced check-in</a><a href="#updates">What needs updating</a><a href="#findings">Findings</a><a href="#missing">Missing updates</a><a href="#recent">Recent installs</a><a href="#sc">Software Center</a><a href="#client">SCCM client</a><a href="#server">SCCM server</a><a href="#wu">Windows Update</a><a href="#dotnet">.NET</a><a href="#dotnetdeps">.NET removal</a><a href="#events">Events</a><a href="#system">System</a><a href="#sources">Data sources</a></nav>'

    W '<section id="diagnosis"><h2>Most likely reason it isn''t updating</h2>'
    if ($Res.Diagnosis.Count -eq 0) { W '<p class="muted">No diagnosis (not enough data).</p>' }
    else {
        $first = $Res.Diagnosis[0]
        W ('<p style="font-size:16px">' + (Badge $first.Severity) + ' <b>' + (Enc $first.Cause) + '</b></p>')
        if ($first.Action) { W ('<p class="fix"><b>Do this first:</b> ' + (Enc $first.Action) + '</p>') }
        $rows = New-RowList
        $n = 0
        foreach ($d in $Res.Diagnosis) { $n++; $rows.Add(@([string]$n, (Badge $d.Severity), ('<b>' + (Enc $d.Cause) + '</b>'), ('<span class="small">' + (Enc $d.Evidence) + '</span>'), ('<span class="fix small">' + (Enc $d.Action) + '</span>'))) }
        W '<h3>All contributing causes (in the order to fix them)</h3>'
        Write-Table @('#', 'Severity', 'Cause', 'Evidence', 'Fix') $rows $null
    }
    if ($Res.RecommendedFixes.Count -gt 0) {
        W '<h3>Suggested repairs</h3>'
        $rows = New-RowList
        foreach ($f in $Res.RecommendedFixes) { $rows.Add(@(('<b>' + (Enc $f.Name) + '</b>'), (Enc $f.Reason), ('<span class="small">' + (Enc (Get-RepairPlanText $f.Name)) + '</span>'))) }
        Write-Table @('Repair', 'Why', 'What it does') $rows $null
        if ($Res.RestartFirst) { W '<p class="fix"><b>Restart the host first:</b> a restart is already pending, and the servicing repair can''t run until it has happened.</p>' }
        W ('<p class="small">Copy <b>analysis.json</b> from this report''s folder to the host, then in an elevated PowerShell on the host (it asks Y/N before each repair and never restarts):</p><pre class="mono small">' +
            (Enc ".\Repair\Invoke-UpdateHealthRepair.ps1 -Fix Recommended -AnalysisPath .\analysis.json -WhatIf   # preview`n.\Repair\Invoke-UpdateHealthRepair.ps1 -Fix Recommended -AnalysisPath .\analysis.json") + '</pre>')
    }
    W '</section>'

    $P = jdict $C 'Probe'
    if ($P -and (jb $P 'Ran')) {
        W '<section id="probe"><h2>Forced SCCM check-in</h2>'
        Write-KV @(
            , @('Started', (Fmt (jt $P 'Started')))
            , @('Finished', (Fmt (jt $P 'Finished')))
            , @('Update scan', ((js $P 'ScanResult') + $(if (js $P 'ScanTime') { ' at ' + (Fmt (jt $P 'ScanTime')) } else { '' }) + $(if (@(jae $P 'ScanErrorCodes').Count) { ' - ' + (@(jae $P 'ScanErrorCodes') -join ', ') } else { '' })))
            , @('Machine policy activity', $(if (jb $P 'PolicyActivity') { 'Yes' } else { 'None logged' }))
            , @('Deployment evaluation ran', $(if (jb $P 'DeploymentEvaluated') { 'Yes' } else { 'Not seen' }))
            , @('State messages sent', $(if (jb $P 'StateMessagesSent') { 'Yes' } else { 'Not seen' }))
            , @('Error lines in client logs', (js $P 'ErrorCount'))
        )
        $rows = New-RowList
        foreach ($a in (ja $P 'Actions')) { $rows.Add(@((Enc (js $a 'Name')), (Enc $(if (jb $a 'Triggered') { 'Triggered' } else { 'FAILED' })), (Enc (js $a 'Error')), (Enc (Fmt (jt $a 'Time'))))) }
        Write-Table @('Action', 'Result', 'Error', 'Time') $rows $null
        $tl = ja $P 'Timeline'
        W "<details><summary>Client log timeline after the check-in ($($tl.Count) lines)</summary>"
        $rows = New-RowList
        foreach ($e in $tl) { $rows.Add(@((Enc (Fmt (jt $e 'Time'))), (Enc (js $e 'Log')), (Enc $(switch (js $e 'Type') { '3' { 'Error' } '2' { 'Warning' } default { 'Info' } })), ('<span class="mono">' + (Enc (js $e 'Message')) + '</span>'))) }
        Write-Table @('Time', 'Log', 'Type', 'Message') $rows $null
        W '</details></section>'
    }

    W '<section id="updates"><h2>What needs to be updated</h2>'
    $rows = New-RowList
    foreach ($u in ($Res.Updates | Sort-Object { Get-SevRank $_.Severity })) { $rows.Add(@((Badge $u.Severity), (Enc $u.Component), (Enc $u.Installed), (Enc $u.Latest), (Enc $u.Status), (Enc $u.Action))) }
    Write-Table @('', 'Component', 'Installed', 'Latest', 'Status', 'Action') $rows 'No version data.'
    W '</section>'

    W '<section id="findings"><h2>Findings - why it isn''t updating</h2>'
    $rows = New-RowList
    foreach ($f in $Res.Findings) {
        $detail = $(if ($f.Detail) { '<div class="small muted">' + (Enc $f.Detail) + '</div>' } else { '' })
        $rows.Add(@((Badge $f.Severity), (Enc $f.Area), ('<b>' + (Enc $f.Title) + '</b>' + $detail), ('<span class="fix">' + (Enc $f.Fix) + '</span>')))
    }
    Write-Table @('Severity', 'Area', 'Finding', 'Recommended fix') $rows 'No findings.'
    if ($Res.Notes.Count -gt 0) { W '<h3>Notes</h3><ul>'; foreach ($n in $Res.Notes) { W ('<li>' + (Enc $n) + '</li>') }; W '</ul>' }
    W '</section>'

    W '<section id="missing"><h2>Missing updates (all sources)</h2>'
    $rows = New-RowList
    foreach ($m in $Res.Missing) { $rows.Add(@((Enc $m.KB), (Enc $m.Title), (Enc $m.Severity), (Enc $m.Sources), (Enc $m.Notes))) }
    Write-Table @('KB', 'Title', 'Severity', 'Seen by', 'Notes') $rows 'No missing updates reported by the client scan, Software Center, WUA scan or the site.'
    W '</section>'

    $daysBack = ji $C 'Meta.DaysBack'; if (-not $daysBack) { $daysBack = 30 }
    W "<section id=`"recent`"><h2>Recent installs (last $daysBack days)</h2>"
    $rows = New-RowList
    foreach ($x in $Res.RecentInstalls) { $rows.Add(@((Enc $x.Time), (Enc $x.Item), (Enc $x.Result), (Enc $x.Source), (Enc $x.Error))) }
    Write-Table @('Time', 'Item', 'Result', 'Source', 'Error') $rows 'No installs recorded in the window.'
    W '</section>'

    W '<section id="sc"><h2>Software Center</h2><h3>Deployed software updates</h3>'
    $rows = New-RowList
    foreach ($u in (ja $C 'Sccm.SoftwareCenterUpdates')) {
        $pc = js $u 'PercentComplete'
        $rows.Add(@((Enc ('KB' + (js $u 'ArticleID'))), (Enc (js $u 'Name')), (Enc (Get-EvalStateName (ji $u 'EvaluationState'))), (Enc (Get-ErrorText (js $u 'ErrorCode'))), (Enc (Fmt (jt $u 'Deadline'))), (Enc $(if ($pc) { "$pc%" } else { '' }))))
    }
    Write-Table @('KB', 'Name', 'State', 'Error', 'Deadline', 'Progress') $rows 'No software updates are deployed to this device in Software Center.'
    W '<h3>Applications</h3>'
    $rows = New-RowList
    foreach ($a in (jae $C 'Sccm.Applications' | Sort-Object { [string](js $_ 'LastInstallTime') } -Descending)) {
        $rows.Add(@((Enc (js $a 'Name')), (Enc (js $a 'SoftwareVersion')), (Enc (js $a 'InstallState')), (Enc (Fmt (jt $a 'LastInstallTime'))), (Enc (Get-ErrorText (js $a 'ErrorCode'))), (Enc $(if (jb $a 'IsMachineTarget') { 'Device' } else { 'User' }))))
    }
    Write-Table @('Name', 'Version', 'Install state', 'Last install', 'Error', 'Target') $rows 'No applications.'
    W '</section>'

    W '<section id="client"><h2>SCCM client</h2><div class="grid"><div>'
    $cacheText = $null; if (js $C 'Sccm.Cache.Location') { $cacheText = (js $C 'Sccm.Cache.Location') + ' - ' + (js $C 'Sccm.Cache.UsedMB') + ' of ' + (js $C 'Sccm.Cache.SizeMB') + ' MB used' }
    $evalText = $null; if (js $C 'Sccm.CcmEval.Summary') { $evalText = (js $C 'Sccm.CcmEval.Summary') + ' (' + (js $C 'Sccm.CcmEval.FileTime') + ')' }
    Write-KV @(
        , @('Installed', (js $C 'Sccm.Installed'))
        , @('CcmExec', ((js $C 'Sccm.ServiceState') + ' / ' + (js $C 'Sccm.ServiceStartMode')))
        , @('Client version', (js $C 'Sccm.ClientVersion'))
        , @('Client GUID', (js $C 'Sccm.ClientId'))
        , @('Site code', (js $C 'Sccm.SiteCode'))
        , @('Management point', (js $C 'Sccm.ManagementPoint'))
        , @('HTTPS state', (js $C 'Sccm.HttpsState'))
        , @('SUP (CCM_UpdateSource)', (js $C 'Sccm.UpdateSource.ContentLocation'))
        , @('SUP from WUAHandler.log', (js $C 'Sccm.WsusUrlFromLog'))
        , @('Last successful scan (logs)', (Fmt (jt $C 'Sccm.LastSuccessfulScan')))
        , @('Last scan failure (logs)', (Fmt (jt $C 'Sccm.LastScanFailure')))
        , @('Cache', $cacheText)
        , @('CCMEval', $evalText)
        , @('Intune enrolled', (js $C 'Sccm.CoManagement.IntuneEnrolled'))
        , @('Co-management flags', (js $C 'Sccm.CoManagement.CoManagementFlags'))
    )
    W '</div><div><h3>Maintenance windows (client)</h3>'
    $rows = New-RowList
    foreach ($w in (ja $C 'Sccm.ServiceWindows')) {
        $du = jl $w 'Duration'
        $rows.Add(@((Enc (Get-WindowTypeName (js $w 'Type'))), (Enc (Fmt (jt $w 'StartTime'))), (Enc (Fmt (jt $w 'EndTime'))), (Enc $(if ($null -ne $du) { [string][math]::Floor($du / 60) } else { '' }))))
    }
    Write-Table @('Type', 'Start', 'End', 'Duration (min)') $rows 'No maintenance windows - deployments can install at any time.'
    W '<h3>Client update scan (CCM_UpdateStatus)</h3>'
    $us = ja $C 'Sccm.UpdateStatus'
    $usSummary = @($us | Group-Object { $st = js $_ 'Status'; if ($st) { $st } else { '?' } } | ForEach-Object { "$($_.Name) $($_.Count)" }) -join ', '
    W ("<p>$($us.Count) updates evaluated: " + (Enc $usSummary) + '</p></div></div>')

    W '<h3>Known failure signatures in CCM logs</h3>'
    $rows = New-RowList
    foreach ($s in (jae $C 'Sccm.LogSignatures' | Sort-Object { Get-SevRank (js $_ 'Severity') })) {
        $hits = js $s 'Hits'; if (-not $hits) { $hits = js $s 'Count' }
        $rows.Add(@((Badge (js $s 'Severity')), (Enc (js $s 'Title')), (Enc $hits), (Enc (Fmt (jt $s 'FirstSeen'))), (Enc (Fmt (jt $s 'LastSeen'))), (Enc (js $s 'LastLog')), ('<span class="mono">' + (Enc (js $s 'Sample')) + '</span>')))
    }
    Write-Table @('Severity', 'Signature', 'Hits', 'First', 'Last', 'Log', 'Latest line') $rows 'No known failure signatures matched.'
    W '<h3>CCMEval checks</h3>'
    $rows = New-RowList
    foreach ($k in (ja $C 'Sccm.CcmEval.Checks')) { $rows.Add(@((Enc (js $k 'Description')), (Enc (js $k 'Result')), (Enc (js $k 'ResultCode')))) }
    Write-Table @('Check', 'Result', 'Code') $rows 'CcmEvalReport.xml not found.'
    W '<h3>CCM log errors and warnings</h3>'
    $rows = New-RowList
    foreach ($l in (ja $C 'Sccm.LogsParsed')) { $rows.Add(@((Enc (js $l 'Log')), (Enc (js $l 'Entries')), (Enc (js $l 'Errors')), (Enc (js $l 'Warnings')))) }
    Write-Table @('Log', 'Entries', 'Errors', 'Warnings') $rows 'No CCM logs parsed.'
    foreach ($grp in (jae $C 'Sccm.LogEntries' | Group-Object { $lg = js $_ 'Log'; if ($lg) { $lg } else { '?' } } | Sort-Object Name)) {
        W ('<details><summary>' + (Enc $grp.Name) + ".log - $($grp.Count) entries</summary>")
        $rows = New-RowList
        foreach ($e in ($grp.Group | Sort-Object { [string](js $_ 'Time') } -Descending)) {
            $rows.Add(@((Enc (Fmt (jt $e 'Time'))), (Enc $(if ((js $e 'Type') -eq '3') { 'Error' } else { 'Warning' })), (Enc (js $e 'Component')), ('<span class="mono">' + (Enc (js $e 'Message')) + '</span>')))
        }
        Write-Table @('Time', 'Type', 'Component', 'Message') $rows $null
        W '</details>'
    }
    W '</section>'

    W '<section id="server"><h2>SCCM server view</h2>'
    if ($script:Infra) {
        $infraHits = @($Res.Findings | Where-Object { $_.Area -eq 'SCCM servers' }).Count
        W ('<p class="small">SCCM server health: ' + $(if ($infraHits) { "<b>$infraHits problem(s) on the SCCM servers affect this device</b> (listed under Findings). " } else { 'nothing found on the SCCM servers that affects this device. ' }) + '<a href="../SccmInfrastructure.html">Open the SCCM infrastructure report</a> (' + (Plural $script:Infra.Findings.Count 'problem') + ' across all sites).</p>')
    }
    if (-not $Res.Server) {
        $msg = $(if ($Res.ServerError) { "Not available: $($Res.ServerError)" } else { 'Not checked. Run the analyzer with -SiteServer <SMS Provider>.' })
        W ('<p class="muted">' + (Enc $msg) + '</p>')
    }
    else {
        $v = $Res.Server
        W ('<p>SMS Provider <b>' + (Enc $Res.ServerName) + '</b>, site ' + (Enc $Res.SiteCode) + ' (' + (Enc $Res.SiteVersion) + '), connected via ' + (Enc $script:Sms.Mode) + '</p>')
        if ($v.Error) { W ('<p class="muted">Query error: ' + (Enc $v.Error) + '</p>') }
        W '<h3>Device records</h3>'
        $rows = New-RowList
        foreach ($x in $v.Records) { $rows.Add(@((Enc $x.ResourceId), (Enc $x.SMSUniqueIdentifier), (Enc $x.Client), (Enc $x.ClientVersion), (Enc $x.Active), (Enc $x.Obsolete), (Enc $x.Build), (Enc $x.LastLogon), (Enc $x.CreationDate))) }
        Write-Table @('ResourceId', 'GUID', 'Client', 'Client version', 'Active', 'Obsolete', 'Build', 'Last logon', 'Created') $rows 'No records.'
        if ($v.Combined) { W '<details><summary>Client status (SMS_CombinedDeviceResources)</summary>'; Write-DictTable $v.Combined ''; W '</details>' }
        $lsc = Fmt $v.LastStatusCheck; if (-not $lsc) { $lsc = 'never' }
        W ('<p>Last update scan result received: <b>' + (Enc $lsc) + "</b> &middot; $($v.ComplianceRows) compliance rows, $($v.InstalledCount) installed, $($v.Required.Count) required</p>")
        W '<h3>Latest cumulative update</h3>'
        $rows = New-RowList
        foreach ($mk in @($v.LatestMicrosoftKbInCatalog)) { if ($mk) { $rows.Add(@((Enc "Microsoft latest ($($Res.LatestKb))"), (Enc $mk.Title), (Enc (YesNo $mk.IsDeployed)), (Enc (YesNo $mk.DeployedToDevice)), (Enc (YesNo $mk.IsSuperseded)), (Enc (FmtDay $mk.DatePosted)))) } }
        if ($v.LatestCuInCatalog) { $cu = $v.LatestCuInCatalog; $rows.Add(@((Enc 'Newest in SCCM catalog'), (Enc $cu.Title), (Enc (YesNo $cu.IsDeployed)), (Enc (YesNo $cu.DeployedToDevice)), (Enc (YesNo $cu.IsSuperseded)), (Enc (FmtDay $cu.DatePosted)))) }
        $patText = $(if ($v.CuSearchPattern) { $v.CuSearchPattern } else { '(unknown)' })
        Write-Table @('', 'Update', 'Deployed', 'To this device', 'Superseded', 'Posted') $rows "No matching cumulative update found in the SCCM catalog for pattern: $patText"
        W '<h3>Required updates (site view)</h3>'
        $rows = New-RowList
        foreach ($u in ($v.Required | Sort-Object { if ($_.DeployedToDevice) { 0 } else { 1 } })) { $rows.Add(@((Enc "KB$($u.Article)"), (Enc $u.Title), (Enc (YesNo $u.DeployedToDevice)), (Enc (YesNo $u.IsDeployed)), (Enc (YesNo $u.IsSuperseded)), (Enc (Get-ErrorText $u.LastError)))) }
        Write-Table @('KB', 'Title', 'Deployed to device', 'Deployed anywhere', 'Superseded', 'Last error') $rows 'The site reports no required updates for this device.'
        W '<h3>Software update deployments to this device</h3>'
        $rows = New-RowList
        foreach ($d in $v.Deployments) { $rows.Add(@((Enc $d.Name), (Enc $d.Collection), (Enc $d.Purpose), (Enc $d.Enabled), (Enc $d.Start), (Enc $d.Deadline), (Enc $d.Updates), (Enc $d.OverrideMaintenanceWindow))) }
        Write-Table @('Deployment', 'Collection', 'Purpose', 'Enabled', 'Available', 'Deadline', 'Updates', 'Ignore MW') $rows "No software update deployments target this device's collections."
        W '<h3>Maintenance windows (collections)</h3>'
        $rows = New-RowList
        foreach ($w in $v.MaintenanceWindows) { $rows.Add(@((Enc $w.Collection), (Enc $w.Name), (Enc $w.Type), (Enc $w.Enabled), (Enc $w.Start), (Enc $w.DurationMin), (Enc $w.Description))) }
        Write-Table @('Collection', 'Name', 'Type', 'Enabled', 'Start', 'Duration (min)', 'Description') $rows "No maintenance windows on this device's collections."
        W ("<details><summary>Collection membership ($($v.Collections.Count))</summary><ul>")
        foreach ($col in ($v.Collections | Sort-Object Name)) { W ('<li>' + (Enc "$($col.Name) ($($col.Id))") + '</li>') }
        W '</ul></details>'
    }
    if ($Res.Wsus -or $Res.WsusError) {
        W '<h3>WSUS</h3>'
        if ($Res.Wsus) { Write-DictTable $Res.Wsus '' } else { W ('<p class="muted">' + (Enc $Res.WsusError) + '</p>') }
    }
    W '</section>'

    W '<section id="wu"><h2>Windows Update</h2><div class="grid"><div>'
    $sdText = $null; if (js $C 'WindowsUpdate.SoftwareDistributionSizeMB') { $sdText = (js $C 'WindowsUpdate.SoftwareDistributionSizeMB') + ' MB' }
    $rpText = $null; if ($null -ne (js $C 'WindowsUpdate.RegistryPol.HeaderOk')) { $rpText = $(if (jb $C 'WindowsUpdate.RegistryPol.HeaderOk') { 'OK' } else { 'CORRUPT header ' + (js $C 'WindowsUpdate.RegistryPol.Header') }) + ', ' + (js $C 'WindowsUpdate.RegistryPol.SizeBytes') + ' bytes' }
    $scanText = 'not run'; if (js $C 'WindowsUpdate.Scan.Mode') { $rc = js $C 'WindowsUpdate.Scan.ResultCode'; if (-not $rc) { $rc = js $C 'WindowsUpdate.Scan.Error' }; $scanText = (js $C 'WindowsUpdate.Scan.Mode') + " - $rc" }
    $dismText = $(if (jb $C 'WindowsUpdate.Dism.Ran') { js $C 'WindowsUpdate.Dism.Output' } else { 'not run' })
    Write-KV @(
        , @('Agent version', (js $C 'WindowsUpdate.AgentVersion'))
        , @('History entries', (js $C 'WindowsUpdate.HistoryTotal'))
        , @('SoftwareDistribution size', $sdText)
        , @('Registry.pol', $rpText)
        , @('Scan during collection', $scanText)
        , @('DISM CheckHealth', $dismText)
    )
    W '<h3>Services</h3>'
    $rows = New-RowList
    foreach ($s in (ja $C 'WindowsUpdate.Services')) { $rows.Add(@((Enc ((js $s 'DisplayName') + ' (' + (js $s 'Name') + ')')), (Enc (js $s 'State')), (Enc (js $s 'StartMode')), (Enc (js $s 'StartName')))) }
    Write-Table @('Service', 'State', 'Start mode', 'Account') $rows 'No service data.'
    W '</div><div><h3>Policy: HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate</h3>'
    Write-DictTable (jdict $C 'WindowsUpdate.Policy') 'No WindowsUpdate policy key.'
    W '<h3>Policy: ...\WindowsUpdate\AU</h3>'
    Write-DictTable (jdict $C 'WindowsUpdate.PolicyAU') 'No AU policy key.'
    W '<details><summary>MDM update policy (PolicyManager)</summary>'
    Write-DictTable (jdict $C 'WindowsUpdate.MdmUpdatePolicy') 'None.'
    W '</details><details><summary>Registered update services</summary>'
    $rows = New-RowList
    foreach ($s in (ja $C 'WindowsUpdate.RegisteredServices')) { $rows.Add(@((Enc (js $s 'Name')), ('<span class="mono">' + (Enc (js $s 'ServiceID')) + '</span>'), (Enc (js $s 'IsDefaultAUService')), (Enc (js $s 'IsManaged')))) }
    Write-Table @('Name', 'ServiceID', 'Default AU', 'Managed') $rows 'None.'
    W '</details></div></div>'
    $histAll = ja $C 'WindowsUpdate.History'
    W "<details><summary>Windows Update history ($($histAll.Count) entries)</summary>"
    $rows = New-RowList
    foreach ($h in $histAll) { $rows.Add(@((Enc (Fmt (jt $h 'Date'))), (Enc (js $h 'Title')), (Enc (js $h 'Result')), (Enc (Get-ErrorText (js $h 'HResult'))), (Enc (js $h 'ClientApplicationID')))) }
    Write-Table @('Date', 'Title', 'Result', 'HResult', 'Client') $rows 'No history.'
    $hf = ja $C 'WindowsUpdate.HotFixes'
    W "</details><details><summary>Installed hotfixes ($($hf.Count))</summary>"
    $rows = New-RowList
    foreach ($h in ($hf | Sort-Object { [string](js $_ 'InstalledOn') } -Descending)) { $rows.Add(@((Enc (js $h 'HotFixID')), (Enc (js $h 'Description')), (Enc (FmtDay (jt $h 'InstalledOn'))), (Enc (js $h 'InstalledBy')))) }
    Write-Table @('HotFix', 'Description', 'Installed on', 'By') $rows 'None.'
    W '</details></section>'

    W '<section id="dotnet"><h2>.NET</h2>'
    Write-KV @(
        , @('.NET Framework 4.x', ((js $C 'DotNet.Framework.FriendlyVersion') + ' (release ' + (js $C 'DotNet.Framework.Release') + ', ' + (js $C 'DotNet.Framework.Version') + ')'))
        , @('.NET Framework 3.5', $(if (jb $C 'DotNet.Framework.Net35Installed') { 'Installed' } else { 'Not installed' }))
    )
    $rows = New-RowList
    foreach ($i in (ja $C 'DotNet.Installs')) { $rows.Add(@((Enc (js $i 'Kind')), (Enc (js $i 'Version')), (Enc (js $i 'Architecture')), ('<span class="mono">' + (Enc (js $i 'Path')) + '</span>'))) }
    Write-Table @('Kind', 'Version', 'Architecture', 'Path') $rows 'No .NET (Core/5+) runtimes or SDKs installed.'
    W '</section>'

    if ($Res.DotNetDeps) {
        $dd = $Res.DotNetDeps
        $scan = $dd.Scan
        W '<section id="dotnetdeps"><h2>.NET dependencies and removal safety</h2>'
        $appCount = @($dd.Consumers | Where-Object { $_.Kind -eq 'App' -or $_.Kind -eq 'Component' } | ForEach-Object { $_.Path } | Select-Object -Unique).Count
        W ('<p>Searched ' + (Enc (js $scan 'DirsScanned')) + ' folders in ' + (Enc (js $scan 'Seconds')) + ' s' + $(if (jb $scan 'Truncated') { ' <b>(time limit reached; results may be incomplete)</b>' } else { '' }) + ": $appCount framework-dependent app(s), " + @($dd.Consumers | Where-Object { $_.Kind -eq 'Process' }).Count + ' running .NET process(es) using shared runtimes' + $(if ($dd.Broken.Count) { ', <b>' + $dd.Broken.Count + ' app(s) that cannot find their runtime</b>' } else { '' }) + '.</p>')
        $rows = New-RowList
        foreach ($it in ($dd.Items | Sort-Object @{ Expression = { @('Runtime', 'AspNetCore', 'WindowsDesktop', 'SDK').IndexOf($_.Kind) } }, @{ Expression = { ConvertTo-Ver $_.Version }; Descending = $true })) {
            $users = @($it.Dependents | Where-Object { $_.Kind -ne 'Process' } | ForEach-Object { $(if ($_.Context) { "$($_.Name) [$($_.Context)]" } else { $_.Name }) } | Select-Object -Unique)
            $support = $(if ($it.Eol) { 'Out of support' } elseif ($it.Superseded) { "Supported (newer patch $($it.Superseded) installed)" } else { 'Supported' })
            $rows.Add(@((Badge $it.Severity), (Enc ((Get-KindLabel $it.Kind) + ' ' + $it.Version)), (Enc $it.Arch), (Enc $support),
                    ('<span class="small">' + (Enc $(if ($users.Count) { ($users | Select-Object -First 8) -join '; ' } else { '-' })) + '</span>'),
                    (Enc (@($it.InUse) -join ', ')), ('<b>' + (Enc $it.Recommendation) + '</b><div class="small muted">' + (Enc $it.Verdict) + '</div>'),
                    ('<span class="small mono">' + (Enc $it.HowToRemove) + '</span>')))
        }
        Write-Table @('', 'Installed', 'Arch', 'Support', 'Used by', 'In use now', 'Verdict', 'How to remove') $rows 'No .NET runtimes or SDKs installed.'
        W '<h3>Apps and the runtime each will use</h3>'
        $rows = New-RowList
        foreach ($c in ($dd.Consumers | Where-Object { $_.Kind -ne 'Process' } | Sort-Object @{ Expression = { if ($_.ResolvesTo) { 1 } else { 0 } } }, Name)) {
            $rows.Add(@((Enc $c.Name), (Enc $c.Kind), (Enc $c.Context), (Enc "$($c.Framework -replace '^Microsoft\.', '') $($c.Requested)"), (Enc $(if ($c.RollForward) { $c.RollForward } else { 'Minor (default)' })),
                    (Enc $c.Arch), $(if ($c.ResolvesTo) { Enc $c.ResolvesTo } else { (Badge 'High') + ' not installed' }), ('<span class="small mono">' + (Enc $c.Path) + '</span>')))
        }
        Write-Table @('App', 'Type', 'Where', 'Requires', 'Roll forward', 'Arch', 'Runs on', 'Path') $rows 'No framework-dependent .NET apps found.'
        $procRows = New-RowList
        foreach ($c in ($dd.Consumers | Where-Object { $_.Kind -eq 'Process' })) { $procRows.Add(@((Enc $c.Name), (Enc $c.Pid), (Enc "$($c.Framework -replace '^Microsoft\.', '') $($c.Requested) ($($c.Arch))"), ('<span class="small mono">' + (Enc $c.Path) + '</span>'))) }
        W "<details><summary>.NET processes running when collected ($($procRows.Count))</summary>"
        Write-Table @('Process', 'PID', 'Loaded runtime', 'Path') $procRows 'None.'
        W '</details>'
        $n2 = @(jae $scan 'Net35Consumers')
        W ('<p class="small">.NET Framework 3.5: ' + $(if (jb $C 'DotNet.Framework.Net35Installed') { 'enabled' } else { 'not enabled' }) + '; apps configured for .NET 2.0/3.5 found: ' + $n2.Count + $(if ($n2.Count) { ' (' + (Enc ((@($n2 | Select-Object -First 5)) -join '; ')) + ')' } else { '' }) + '.</p>')
        W ('<p class="small muted">How verdicts are made: each app''s *.runtimeconfig.json says which runtime it needs and its roll-forward policy; the analyzer applies the same rules the .NET host uses to see which installed version it runs on, then re-runs that with each runtime removed. Searched: Program Files, ProgramData, inetpub and IIS site folders, service and scheduled-task folders, per-user Programs and .NET tools' + $(if (@(jae $scan 'Roots').Count) { '' } else { '' }) + '. Apps on network shares, removable drives or other folders are not seen unless collected with -DotNetScanPath or -DotNetScanAllDrives. Self-contained apps carry their own runtime and are not affected.</p>')
        W '</section>'
    }

    W '<section id="events"><h2>Event log highlights</h2><h3>Most frequent errors</h3>'
    $rows = New-RowList
    foreach ($g in $Res.EventGroups) { $rows.Add(@((Enc $g.Log), (Enc $g.Provider), (Enc $g.Id), (Enc $g.Count), (Enc $g.Last), ('<span class="small">' + (Enc $g.Sample) + '</span>'))) }
    Write-Table @('Log', 'Source', 'ID', 'Count', 'Last', 'Sample') $rows 'No error events in the window.'
    foreach ($grp in (jae $C 'Events' | Group-Object { $tg = js $_ 'Tag'; if ($tg) { $tg } else { '?' } } | Sort-Object Name)) {
        W ('<details><summary>' + (Enc $grp.Name) + " - $($grp.Count) events</summary>")
        $rows = New-RowList
        foreach ($e in ($grp.Group | Sort-Object { [string](js $_ 'Time') } -Descending | Select-Object -First 300)) {
            $ln = js $e 'LevelName'; if (-not $ln) { $ln = js $e 'Level' }
            $rows.Add(@((Enc (Fmt (jt $e 'Time'))), (Enc $ln), (Enc (js $e 'Provider')), (Enc (js $e 'Id')), ('<span class="small">' + (Enc (js $e 'Message')) + '</span>')))
        }
        Write-Table @('Time', 'Level', 'Source', 'ID', 'Message') $rows $null
        W '</details>'
    }
    W '<h3>Event logs queried</h3>'
    $rows = New-RowList
    foreach ($s in (ja $C 'EventLogStatus')) { $rows.Add(@((Enc (js $s 'Tag')), (Enc (js $s 'Log')), (Enc (js $s 'Count')), (Enc (js $s 'Error')))) }
    Write-Table @('Query', 'Log', 'Events', 'Error') $rows 'None.'
    W '</section>'

    $D = jdict $C 'Diagnostics'
    if ($D) {
        W '<section id="deep"><h2>Deeper diagnostics</h2><div class="grid"><div><h3>Restart blockers</h3>'
        $fs = ji $D 'FastStartup.HiberbootEnabled'
        Write-KV @(
            , @('Pending restart', $(if (jb $C 'PendingReboot.Any') { @(jae $C 'PendingReboot.Reasons') -join ', ' } else { 'No' }))
            , @('Uptime (days)', (js $C 'System.UptimeDays'))
            , @('Fast Startup', $(if ($fs -eq 1) { 'On (Shut down does not restart Windows)' } elseif ($fs -eq 0) { 'Off' } else { 'Unknown' }))
            , @('SCCM restart scheduled', $(if (jdict $D 'CcmRebootData') { 'Yes' } else { 'No' }))
            , @('Console user', (js $D 'ConsoleUser'))
            , @('Sessions', (js $D 'Sessions'))
            , @('On battery', $(if (jb $D 'Battery.Present') { $(if (jb $D 'Battery.OnBattery') { 'Yes (' + (js $D 'Battery.ChargePercent') + '%)' } else { 'No (AC)' }) } else { 'No battery' }))
            , @('Windows Installer busy', $(if (jb $D 'MsiBusy') { 'Yes' } else { 'No' }))
            , @('Servicing pending (pending.xml)', $(if (jb $D 'PendingXml.Present') { 'Yes, ' + (Fmt (jt $D 'PendingXml.LastWrite')) } else { 'No' }))
            , @('WMI repository', (js $D 'WmiRepository'))
            , @('WinRE', (js $D 'WinRE.Status'))
        )
        W '<h3>Installer / servicing processes running</h3>'
        $rows = New-RowList
        foreach ($b in (ja $D 'BusyProcesses')) { $rows.Add(@((Enc (js $b 'Name')), (Enc (js $b 'Id')), (Enc (Fmt (jt $b 'StartTime'))), (Enc (js $b 'RunningMinutes')))) }
        Write-Table @('Process', 'PID', 'Started', 'Running (min)') $rows 'None running.'
        W '</div><div><h3>Volumes and partitions</h3>'
        $rows = New-RowList
        foreach ($vv in (ja $D 'Volumes')) { $rows.Add(@((Enc $(if (js $vv 'DriveLetter') { js $vv 'DriveLetter' } else { '(no letter)' })), (Enc (js $vv 'Label')), (Enc (js $vv 'FileSystem')), (Enc (js $vv 'CapacityMB')), (Enc (js $vv 'FreeMB')))) }
        foreach ($pp in (ja $D 'Partitions')) { $rows.Add(@((Enc ('Disk ' + (js $pp 'Disk') + ' part ' + (js $pp 'Partition'))), (Enc (js $pp 'Type')), '', (Enc (js $pp 'SizeMB')), (Enc (js $pp 'FreeMB')))) }
        Write-Table @('Volume', 'Label / type', 'FS', 'Size MB', 'Free MB') $rows 'No volume data.'
        W '<h3>SCCM client schedules and certificates</h3>'
        $rows = New-RowList
        foreach ($sc in (ja $D 'ClientSchedules')) { $rows.Add(@((Enc (js $sc 'Schedule')), (Enc (Fmt (jt $sc 'LastTriggerTime'))))) }
        foreach ($ce in (ja $D 'SmsCertificates')) { $rows.Add(@((Enc ('Certificate: ' + (js $ce 'FriendlyName'))), (Enc ('expires ' + (Fmt (jt $ce 'NotAfter')) + $(if (jb $ce 'Expired') { ' (EXPIRED)' } else { '' }))))) }
        Write-Table @('Item', 'Last run / expiry') $rows 'No data.'
        W '</div></div>'
        $cbs = ja $D 'CbsErrors.Recent'
        W "<details><summary>Servicing (CBS.log) errors ($($cbs.Count) shown)</summary>"
        $rows = New-RowList
        foreach ($e in $cbs) { $rows.Add(@((Enc (Fmt (jt $e 'Time'))), (Enc (js $e 'Component')), ('<span class="mono">' + (Enc (js $e 'Message')) + '</span>'))) }
        Write-Table @('Time', 'Component', 'Message') $rows 'No CBS errors in the window.'
        W '</details></section>'
    }

    W '<section id="system"><h2>System</h2><div class="grid"><div>'
    $pending = $(if (jb $C 'PendingReboot.Any') { @(jae $C 'PendingReboot.Reasons') -join ', ' } else { 'No' })
    $verText = js $C 'System.DisplayVersion'; if (-not $verText) { $verText = js $C 'System.ReleaseId' }
    $collector = (js $C 'Meta.CollectorVersion') + ' as ' + (js $C 'Meta.RunAsUser') + $(if (jb $C 'Meta.RunAsAdmin') { ' (elevated)' } else { ' (NOT elevated)' })
    Write-KV @(
        , @('Computer', (js $C 'System.ComputerName'))
        , @('FQDN', (js $C 'System.Fqdn'))
        , @('Domain', (js $C 'System.Domain'))
        , @('Model', ((js $C 'System.Manufacturer') + ' ' + (js $C 'System.Model')))
        , @('Serial', (js $C 'System.SerialNumber'))
        , @('BIOS', (js $C 'System.BiosVersion'))
        , @('OS', (js $C 'System.OSCaption'))
        , @('Edition', (js $C 'System.EditionID'))
        , @('Version', $verText)
        , @('Build', (js $C 'System.FullBuild'))
        , @('Architecture', ((js $C 'System.ProcessorArchitecture') + ' / ' + (js $C 'System.OSArchitecture')))
        , @('CPU', (js $C 'System.CpuName'))
        , @('Memory', ((js $C 'System.MemoryGB') + ' GB'))
        , @('System drive', ((js $C 'System.SystemDrive') + ' ' + (js $C 'System.SystemDriveFreeGB') + ' GB free of ' + (js $C 'System.SystemDriveSizeGB') + ' GB'))
        , @('Installed', (Fmt (jt $C 'System.InstallDate')))
        , @('Last boot', (Fmt (jt $C 'System.LastBootTime')))
        , @('Uptime (days)', (js $C 'System.UptimeDays'))
        , @('Pending restart', $pending)
        , @('Time source', (js $C 'TimeSync.Source'))
        , @('Secure Boot', (js $C 'SecureBoot.Enabled'))
        , @('Secure Boot 2023 CA status', (js $C 'SecureBoot.Servicing.UEFICA2023Status'))
        , @('Collector', $collector)
    )
    W '</div><div><h3>Network</h3>'
    $rows = New-RowList
    foreach ($a in (ja $C 'Network.Adapters')) { $rows.Add(@((Enc (js $a 'Description')), (Enc (js $a 'IPAddress')), (Enc (js $a 'Gateway')), (Enc (js $a 'DnsServers')))) }
    Write-Table @('Adapter', 'IP', 'Gateway', 'DNS') $rows 'No adapters.'
    W ('<p class="small mono">' + (Enc (js $C 'Network.WinHttpProxy')) + '</p>')
    W '<h3>Connectivity tests (from the device)</h3>'
    $rows = New-RowList
    foreach ($t in (ja $C 'Network.Connectivity')) { $rows.Add(@((Enc (js $t 'Purpose')), (Enc ((js $t 'Host') + ':' + (js $t 'Port'))), (Enc $(if (jb $t 'DnsOk') { 'OK' } else { 'FAIL' })), (Enc $(if (jb $t 'TcpOk') { 'OK' } else { 'FAIL' })), (Enc (js $t 'Http')), (Enc (js $t 'Error')))) }
    Write-Table @('Purpose', 'Target', 'DNS', 'TCP', 'HTTP', 'Error') $rows 'Connectivity tests were skipped.'
    W '</div></div>'
    $secErr = ja $C 'Meta.SectionErrors'
    if ($secErr.Count -gt 0) {
        W "<details><summary>Collector section errors ($($secErr.Count))</summary>"
        $rows = New-RowList
        foreach ($e in $secErr) { $rows.Add(@((Enc (js $e 'Section')), (Enc (js $e 'Error')))) }
        Write-Table @('Section', 'Error') $rows $null
        W '</details>'
    }
    W '</section>'

    W '<section id="sources"><h2>Data sources</h2>'
    $smsText = $(if ($Res.ServerName) { "$($Res.ServerName) site $($Res.SiteCode)" } else { 'not used' })
    $wsusText = $(if ($Res.Wsus) { $Res.Wsus.Server } elseif ($Res.WsusError) { $Res.WsusError } else { 'not used' })
    Write-KV @(
        , @('Windows 11 release information', (Get-SourceText 'windows11-release-information.html'))
        , @('Windows 10 release information', (Get-SourceText 'windows10-release-information.html'))
        , @('Windows Server release information', (Get-SourceText 'windows-server-release-information.html'))
        , @('.NET releases index', (Get-SourceText 'dotnet-releases-index.json'))
        , @('SCCM SMS Provider', $smsText)
        , @('WSUS', $wsusText)
        , @('Bundle', $Res.BundlePath)
        , @('Analyzer', "PowerShell $AnalyzerVersion")
    )
    W ('<p class="small muted">Microsoft pages: ' + (Enc $Win11Url) + ', ' + (Enc $Win10Url) + ' and ' + (Enc $ServerUrls[0]) + '</p></section>')
    W '</main></body></html>'
    return $script:SB.ToString()
}

function Build-Index($Results, [string]$Root) {
    $script:SB = New-Object System.Text.StringBuilder
    W ('<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><title>Update Health Summary</title><style>' + $Css + '</style></head><body>')
    W ("<header><h1>Update Health Summary</h1><div class=`"sub`">$($Results.Count) devices &middot; " + (Enc (Fmt (Get-Date))) + '</div></header><main>')
    if ($script:Infra) { W ('<section><b>SCCM servers:</b> ' + (Plural @($script:Infra.Findings | Where-Object { @('Critical', 'High') -contains $_.Severity }).Count 'critical/high problem') + ' across ' + (Plural @($script:Infra.Sites).Count 'site') + '. <a href="SccmInfrastructure.html">Open the SCCM infrastructure report</a></section>') }
    W '<section>'
    $rows = New-RowList
    foreach ($x in ($Results | Sort-Object @{ Expression = { if ((Get-SevCount $_ 'Critical') -gt 0) { 0 } else { 1 } } }, @{ Expression = { Get-SevCount $_ 'High' }; Descending = $true })) {
        $top = $x.Findings | Select-Object -First 1
        $rel = $x.ReportPath
        if ($rel -and $rel.StartsWith($Root, [StringComparison]::OrdinalIgnoreCase)) { $rel = $rel.Substring($Root.Length).TrimStart('\', '/').Replace('\', '/') }
        $crit = Get-SevCount $x 'Critical'; $high = Get-SevCount $x 'High'
        $rows.Add(@((Enc $x.ComputerName), (Enc (Fmt $x.CollectedAt)), (Enc $x.FullBuild),
                $(if ($crit -gt 0) { (Badge 'Critical') + " $crit" } else { '0' }), $(if ($high -gt 0) { (Badge 'High') + " $high" } else { '0' }),
                [string](Get-SevCount $x 'Medium'), $(if ($top) { Enc $top.Title } else { '' }), ('<a href="' + (Enc $rel) + '">open</a>')))
    }
    Write-Table @('Computer', 'Collected', 'Build', 'Critical', 'High', 'Medium', 'Top finding', 'Report') $rows 'No results.'
    W '</section></main></body></html>'
    return $script:SB.ToString()
}

#endregion

#region JSON output -------------------------------------------------------------------------

function ConvertTo-Plain($o) {
    # Converts report objects into Dictionary/List graphs for JavaScriptSerializer.
    if ($null -eq $o) { return $null }
    if ($o -is [string] -or $o -is [ValueType]) { if ($o -is [datetime]) { return (Fmt $o) }; return $o }
    if ($o -is [System.Collections.IDictionary]) {
        $d = New-Object 'System.Collections.Generic.Dictionary[string,object]'
        foreach ($k in $o.Keys) { $d[[string]$k] = ConvertTo-Plain $o[$k] }
        return ,$d
    }
    if ($o -is [System.Collections.IEnumerable]) {
        $l = New-Object System.Collections.Generic.List[object]
        foreach ($x in $o) { $l.Add((ConvertTo-Plain $x)) }
        return ,$l
    }
    if ($o -is [psobject]) {
        $d = New-Object 'System.Collections.Generic.Dictionary[string,object]'
        foreach ($p in $o.PSObject.Properties) { $d[$p.Name] = ConvertTo-Plain $p.Value }
        return ,$d
    }
    return [string]$o
}

function Export-AnalysisJson($Res, [string]$Path) {
    $summary = [ordered]@{}
    foreach ($s in @('Critical', 'High', 'Medium', 'Low', 'Info')) { $summary[$s] = Get-SevCount $Res $s }
    $doc = [ordered]@{
        ComputerName = $Res.ComputerName; CollectedAt = (Fmt $Res.CollectedAt); AnalyzedAt = (Fmt (Get-Date)); AnalyzerVersion = "PowerShell $AnalyzerVersion"
        Summary = $summary; Diagnosis = $Res.Diagnosis; RecommendedFixes = @($Res.RecommendedFixes); RestartFirst = $Res.RestartFirst
        RepairCommand = $(if ($Res.RecommendedFixes.Count) { '.\Repair\Invoke-UpdateHealthRepair.ps1 -Fix Recommended -AnalysisPath .\analysis.json' } else { $null }); Updates = $Res.Updates; Findings = $Res.Findings; MissingUpdates = $Res.Missing; RecentInstalls = $Res.RecentInstalls; Notes = $Res.Notes
        MicrosoftData = [ordered]@{
            WindowsVersions = @($script:WinVersions | Where-Object { $_.Family -eq 'Client' }).Count
            WindowsReleaseBuilds = (@($script:WinReleases.Keys | Where-Object { $_ -like 'Client|*' } | ForEach-Object { $script:WinReleases[$_].Count }) | Measure-Object -Sum).Sum
            ServerVersions = @($script:WinVersions | Where-Object { $_.Family -eq 'Server' }).Count
            ServerReleaseBuilds = (@($script:WinReleases.Keys | Where-Object { $_ -like 'Server|*' } | ForEach-Object { $script:WinReleases[$_].Count }) | Measure-Object -Sum).Sum
            DotNetChannels = $script:DotNetChannels.Count
        }
    }
    if ($Res.Server) {
        $v = $Res.Server
        $doc.SccmServer = [ordered]@{
            Server = $Res.ServerName; SiteCode = $Res.SiteCode; ResourceId = $v.ResourceId; Records = $v.Records.Count
            Collections = @($v.Collections | ForEach-Object { $_.Name }); Deployments = $v.Deployments; MaintenanceWindows = $v.MaintenanceWindows
            LastStatusCheck = (Fmt $v.LastStatusCheck); Combined = $v.Combined
            RequiredUpdates = @($v.Required | ForEach-Object { [ordered]@{ KB = "KB$($_.Article)"; Title = $_.Title; DeployedToDevice = $_.DeployedToDevice; IsDeployed = $_.IsDeployed; LastError = $_.LastError } })
            Error = $v.Error
        }
    }
    if ($Res.Wsus) { $doc.Wsus = $Res.Wsus }
    if ($Res.DotNetDeps) {
        $doc.DotNetDependencies = [ordered]@{
            Installs = @($Res.DotNetDeps.Items | ForEach-Object {
                    [ordered]@{ Kind = $_.Kind; Version = $_.Version; Arch = $_.Arch; OutOfSupport = $_.Eol; SupersededBy = $_.Superseded; Removable = $_.Removable
                        Recommendation = $_.Recommendation; Verdict = $_.Verdict; UsedBy = @($_.Dependents | ForEach-Object { $_.Name } | Select-Object -Unique)
                        InUse = @($_.InUse); InstalledBy = @($_.InstalledBy); HowToRemove = $_.HowToRemove }
                })
            Apps = @($Res.DotNetDeps.Consumers | Where-Object { $_.Kind -ne 'Process' } | ForEach-Object {
                    [ordered]@{ Name = $_.Name; Kind = $_.Kind; Context = $_.Context; Path = $_.Path; Framework = $_.Framework; Requested = $_.Requested; RollForward = $_.RollForward; Arch = $_.Arch; ResolvesTo = $_.ResolvesTo }
                })
            BrokenApps = @($Res.DotNetDeps.Broken | ForEach-Object { [ordered]@{ Name = $_.Name; Framework = $_.Framework; Requested = $_.Requested; Path = $_.Path } })
        }
    }
    $json = ConvertTo-Json -InputObject (ConvertTo-Plain $doc) -Depth 12
    [System.IO.File]::WriteAllText($Path, $json, (New-Object System.Text.UTF8Encoding($false)))
}

#endregion

#region Results window ----------------------------------------------------------------------

function Get-SystemSummary($Res) {
    $osRow = $Res.Updates | Where-Object { $_.Component -like '*cumulative update' } | Select-Object -First 1
    $verRow = $Res.Updates | Where-Object { $_.Component -like '*feature version' -or $_.Component -like '*(version)' } | Select-Object -First 1
    $kb = $null
    if ($osRow -and $osRow.Latest -match '(KB\d+)') { $kb = $Matches[1] }
    $netBad = @($Res.Updates | Where-Object { $_.Component -match '\.NET' -and @('Critical', 'High', 'Medium') -contains $_.Severity }).Count
    $worst = 'OK'
    foreach ($f in $Res.Findings) { if ((Get-SevRank $f.Severity) -lt (Get-SevRank $worst)) { $worst = $f.Severity } }
    return [pscustomobject]@{
        Computer   = $Res.ComputerName
        OS         = $(if ($verRow) { $verRow.Installed } else { $null })
        Build      = $Res.FullBuild
        Windows    = $(if ($osRow) { $osRow.Status } else { 'Not checked' })
        LatestKb   = $(if ($osRow -and $osRow.Status -ne 'Current') { $kb } else { $null })
        Support    = $(if ($verRow) { $verRow.Status } else { $null })
        DotNet     = $(if ($netBad -gt 0) { "$netBad to update" } else { 'OK' })
        Reason     = $(if ($Res.Diagnosis.Count -gt 0) { $Res.Diagnosis[0].Cause } else { $null })
        Critical   = (Get-SevCount $Res 'Critical')
        High       = (Get-SevCount $Res 'High')
        Medium     = (Get-SevCount $Res 'Medium')
        Worst      = $worst
    }
}

function Get-SevColor([string]$Sev) {
    switch ($Sev) {
        'Critical' { return [System.Drawing.Color]::FromArgb(255, 205, 205) }
        'High'     { return [System.Drawing.Color]::FromArgb(255, 222, 190) }
        'Medium'   { return [System.Drawing.Color]::FromArgb(255, 243, 190) }
        'Low'      { return [System.Drawing.Color]::FromArgb(219, 234, 254) }
        default    { return [System.Drawing.Color]::FromArgb(222, 242, 222) }
    }
}

function New-Grid([string[]]$Columns, [int[]]$Weights, [bool]$Wrap) {
    $g = New-Object System.Windows.Forms.DataGridView
    $g.Dock = 'Fill'
    $g.ReadOnly = $true
    $g.AllowUserToAddRows = $false
    $g.AllowUserToDeleteRows = $false
    $g.AllowUserToResizeRows = $false
    $g.RowHeadersVisible = $false
    $g.SelectionMode = 'FullRowSelect'
    $g.MultiSelect = $false
    $g.AutoSizeColumnsMode = 'Fill'
    $g.BackgroundColor = [System.Drawing.Color]::White
    $g.BorderStyle = 'None'
    if ($Wrap) {
        $g.DefaultCellStyle.WrapMode = 'True'
        $g.AutoSizeRowsMode = 'AllCells'
    }
    for ($i = 0; $i -lt $Columns.Count; $i++) {
        $idx = $g.Columns.Add("c$i", $Columns[$i])
        if ($Weights -and $i -lt $Weights.Count) { $g.Columns[$idx].FillWeight = $Weights[$i] }
    }
    return $g
}

function Build-InfraReport($Inf) {
    $script:SB = New-Object System.Text.StringBuilder(131072)
    $sites = @($Inf.Sites | ForEach-Object { js $_ 'SiteCode' } | Where-Object { $_ })
    W ('<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>SCCM infrastructure health</title><style>' + $Css + '</style></head><body>')
    W ('<header><h1>SCCM infrastructure health</h1><div class="sub">' + (Enc ("Sites: " + $(if ($sites.Count) { $sites -join ', ' } else { 'unknown' }) + " · servers: $($Inf.Servers.Count) · last $($Inf.Days) days · generated " + (Fmt $Inf.Generated))) + '</div><div class="chips">')
    foreach ($s in @('Critical', 'High', 'Medium')) { W ("<div class=`"chip`"><b>$(@($Inf.Findings | Where-Object { $_.Severity -eq $s }).Count)</b>$s</div>") }
    W '</div></header><main>'
    W '<nav><a href="#problems">Problems</a><a href="#sites">Sites and servers</a><a href="#sync">Update sync</a><a href="#components">Component status</a><a href="#sitesys">Site system status</a><a href="#content">DP content</a><a href="#statmsg">Status messages</a><a href="#logs">Server logs</a><a href="#collection">Data collection</a></nav>'

    W '<section id="problems"><h2>Problems found, worst first</h2>'
    $rows = New-RowList
    foreach ($f in $Inf.Findings) { $rows.Add(@((Badge $f.Severity), (Enc $f.SiteCode), (Enc $f.Server), ('<b>' + (Enc $f.Title) + '</b><div class="small muted">' + (Enc $f.Detail) + '</div>'), ('<span class="fix small">' + (Enc $f.Fix) + '</span>'))) }
    Write-Table @('Severity', 'Site', 'Server', 'Problem', 'Fix') $rows 'No problems found on the SCCM servers.'
    W '</section>'

    W '<section id="sites"><h2>Sites and servers</h2>'
    $rows = New-RowList
    foreach ($s in $Inf.Sites) { $rows.Add(@((Enc (js $s 'SiteCode')), (Enc (js $s 'SiteName')), (Enc $SiteTypeNames[(js $s 'Type')]), (Enc (js $s 'ServerName')), (Enc (js $s 'Version')), (Enc $SiteStatusNames[(js $s 'Status')]), (Enc (js $s 'ReportingSiteCode')))) }
    Write-Table @('Site', 'Name', 'Type', 'Site server', 'Version', 'Status', 'Parent') $rows 'No site information (not connected).'
    $rows = New-RowList
    foreach ($k in $Inf.Servers.Keys) {
        $sv = $Inf.Servers[$k]
        $src = @($Inf.LogSources | Where-Object { $_.Server -eq $k })
        $read = @($src | Where-Object { -not $_.Error }).Count
        $rows.Add(@((Enc $k), (Enc ($sv.Sites -join ', ')), ('<span class="small">' + (Enc ($sv.Roles -join ', ')) + '</span>'), (Enc $(if ($src.Count) { "$read of $($src.Count) read" } else { '-' }))))
    }
    W '<h3>Site systems</h3>'
    Write-Table @('Server', 'Sites', 'Roles', 'Logs') $rows 'No site systems listed.'
    W '</section>'

    W '<section id="sync"><h2>Software update point synchronization</h2>'
    $rows = New-RowList
    foreach ($s in $Inf.SupSync) {
        $bad = ($s.Error -or ($null -ne $s.AgeDays -and $s.AgeDays -gt 2) -or -not $s.LastSuccess)
        $rows.Add(@($(if ($bad) { Badge 'High' } else { Badge 'OK' }), (Enc $s.SiteCode), (Enc $s.Server), (Enc $s.Upstream), (Enc ((Fmt $s.LastSuccess) + $(if ($null -ne $s.AgeDays) { " ($($s.AgeDays) d ago)" } else { '' }))), (Enc ($s.State + $(if ($s.StateTime) { ' at ' + (Fmt $s.StateTime) } else { '' }))), (Enc $s.Error), (Enc $s.Catalog)))
    }
    Write-Table @('', 'Site', 'SUP', 'Upstream', 'Last successful sync', 'Last state', 'Last error', 'Catalog') $rows 'No SUP sync status (no software update point, or not connected).'
    W '</section>'

    W '<section id="components"><h2>Component status (Critical and Warning, since midnight)</h2>'
    $rows = New-RowList
    foreach ($c in ($Inf.Components | Sort-Object { js $_ 'Status' } -Descending)) { $rows.Add(@($(if ((js $c 'Status') -eq '2') { Badge 'High' } else { Badge 'Medium' }), (Enc (js $c 'SiteCode')), (Enc (js $c 'MachineName')), (Enc (js $c 'ComponentName')), (Enc (js $c 'Errors')), (Enc (js $c 'Warnings')))) }
    Write-Table @('Status', 'Site', 'Server', 'Component', 'Errors', 'Warnings') $rows 'All components OK.'
    W '</section>'

    W '<section id="sitesys"><h2>Site system status (not OK)</h2>'
    $rows = New-RowList
    foreach ($s in $Inf.SiteSystems) { $rows.Add(@($(if ($s.Status -eq '2') { Badge 'High' } else { Badge 'Medium' }), (Enc $s.SiteCode), (Enc $s.Server), (Enc $s.Role), (Enc $(if ($s.PercentFree) { "$($s.PercentFree)%" + $(if ($s.FreeGB) { " ($($s.FreeGB) GB)" } else { '' }) } else { '' })))) }
    Write-Table @('Status', 'Site', 'Server', 'Role', 'Storage free') $rows 'All site system roles OK.'
    W '</section>'

    W '<section id="content"><h2>Distribution point content not in a good state</h2>'
    $rows = New-RowList
    foreach ($g in $Inf.DpContent) { $rows.Add(@($(if ($g.State -in '3', '6') { Badge 'High' } elseif ($g.State -in '2', '5') { Badge 'Medium' } else { Badge 'Info' }), (Enc $g.SiteCode), (Enc $g.Server), (Enc $g.StateName), [string]$g.Count, ('<span class="small mono">' + (Enc ($g.Packages -join ', ')) + '</span>'))) }
    Write-Table @('', 'Site', 'Distribution point', 'State', 'Packages', 'Examples') $rows 'All content is installed on all distribution points.'
    W '</section>'

    W "<section id=`"statmsg`"><h2>Error status messages (last $($Inf.Days) days)</h2>"
    $rows = New-RowList
    foreach ($m in ($Inf.StatusMessages | Sort-Object { ji $_ 'Count' } -Descending)) {
        $id = js $m 'MessageID'
        $rows.Add(@((Enc (js $m 'SiteCode')), (Enc (js $m 'MachineName')), (Enc (js $m 'Component')), (Enc ($id + $(if ($StatusMessageNames[$id]) { ' ' + $StatusMessageNames[$id] } else { '' }))), [string](ji $m 'Count'), (Enc (Fmt (ConvertTo-DateValue (js $m 'Last')))), ('<span class="small">' + (Enc (Short (@(jae $m 'Strings') -join ' | ') 400)) + '</span>')))
    }
    Write-Table @('Site', 'Server', 'Component', 'Message ID', 'Count', 'Last', 'Details (insertion strings)') $rows 'No error status messages read (none, or connected over the AdminService).'
    W '<p class="small muted">Full text of a message: Monitoring > System Status > Status Message Queries, or right-click the component in Component Status > Show Messages.</p></section>'

    W "<section id=`"logs`"><h2>Errors in the server logs (last $($Inf.Days) days)</h2>"
    foreach ($srv in (@($Inf.LogGroups | ForEach-Object { $_.Server }) | Select-Object -Unique)) {
        W ('<h3>' + (Enc $srv) + '</h3>')
        $rows = New-RowList
        foreach ($g in ($Inf.LogGroups | Where-Object { $_.Server -eq $srv } | Sort-Object Log, @{ Expression = { $_.Count }; Descending = $true })) {
            $rows.Add(@((Enc $g.Log), [string]$g.Count, (Enc (Fmt $g.First)), (Enc (Fmt $g.Last)), ('<span class="small mono">' + (Enc (Short $g.Sample 500)) + '</span>')))
        }
        Write-Table @('Log', 'Count', 'First', 'Last', 'Latest example') $rows $null
    }
    if (@($Inf.LogGroups).Count -eq 0) { W '<p class="muted">No errors in the logs that were read (see Data collection for logs that could not be read).</p>' }
    W '</section>'

    W '<section id="collection"><h2>Data collection</h2>'
    $rows = New-RowList
    foreach ($c in $Inf.Connections) { $rows.Add(@((Enc (js $c 'Server')), (Enc (js $c 'SiteCode')), (Enc (js $c 'Mode')), $(if (jb $c 'Connected') { Badge 'OK' } else { Badge 'High' }), ('<span class="small">' + (Enc (js $c 'Error')) + '</span>'))) }
    W '<h3>SMS Provider connections</h3>'
    Write-Table @('Server', 'Site', 'Method', 'Connected', 'Error') $rows 'No -SiteServer given.'
    $rows = New-RowList
    foreach ($l in ($Inf.LogSources | Sort-Object Server, Log)) { $rows.Add(@((Enc $l.Server), (Enc $l.Log), $(if ($l.Error) { '<span class="small muted">' + (Enc $l.Error) + '</span>' } else { '<span class="small mono">' + (Enc $l.Path) + '</span>' }), [string]$l.Errors, [string]$l.Warnings)) }
    W '<h3>Server logs</h3>'
    Write-Table @('Server', 'Log', 'Path / why not read', 'Errors', 'Warnings') $rows 'Server logs were not read (-NoServerLogs, or no site systems listed).'
    $queryErrors = New-Object System.Collections.Generic.List[string]
    foreach ($qe in $Inf.QueryErrors) { $queryErrors.Add([string]$qe) }
    if ($queryErrors.Count -gt 0) {
        W '<h3>Queries that failed</h3><ul>'
        foreach ($qe in $queryErrors) { W ('<li class="small">' + (Enc $qe) + '</li>') }
        W '</ul>'
    }
    W '</section></main></body></html>'
    return $script:SB.ToString()
}

function Export-InfraJson($Inf, [string]$Path) {
    $doc = [ordered]@{
        Generated = (Fmt $Inf.Generated); Days = $Inf.Days; AnalyzerVersion = "PowerShell $AnalyzerVersion"
        Findings = $Inf.Findings; Sites = $Inf.Sites; Servers = $Inf.Servers.Values; SupSync = $Inf.SupSync
        Components = $Inf.Components; SiteSystems = $Inf.SiteSystems; DpContent = $Inf.DpContent; StatusMessages = $Inf.StatusMessages
        LogErrors = $Inf.LogGroups; LogSources = $Inf.LogSources; Connections = $Inf.Connections; Errors = $Inf.QueryErrors
    }
    $json = ConvertTo-Json -InputObject (ConvertTo-Plain $doc) -Depth 8
    [System.IO.File]::WriteAllText($Path, $json, (New-Object System.Text.UTF8Encoding($false)))
}

function Show-ResultsWindow($Results) {
    try {
        Add-Type -AssemblyName System.Windows.Forms
        Add-Type -AssemblyName System.Drawing
    }
    catch { Write-Warning "Results window unavailable: $($_.Exception.Message)"; return }
    [System.Windows.Forms.Application]::EnableVisualStyles()

    $ui = @{}
    $form = New-Object System.Windows.Forms.Form
    $form.Text = "UpdateHealthKit - $($Results.Count) system(s) analyzed"
    $form.Size = New-Object System.Drawing.Size(1300, 820)
    $form.StartPosition = 'CenterScreen'
    $form.Font = New-Object System.Drawing.Font('Segoe UI', 9)

    $header = New-Object System.Windows.Forms.Label
    $header.Dock = 'Top'
    $header.Height = 30
    $header.Padding = New-Object System.Windows.Forms.Padding(8, 7, 0, 0)
    $header.Font = New-Object System.Drawing.Font('Segoe UI', 10, [System.Drawing.FontStyle]::Bold)
    $header.Text = 'Systems - select one to see the most likely reason it is not updating, what it needs, and the evidence'

    $split = New-Object System.Windows.Forms.SplitContainer
    $split.Dock = 'Fill'
    $split.Orientation = 'Horizontal'

    $sysGrid = New-Grid @('Computer', 'OS', 'Build', 'Windows updates', 'Latest KB needed', 'Most likely reason', 'Support', '.NET', 'Critical', 'High') @(100, 140, 75, 150, 80, 260, 120, 70, 45, 40) $false
    $split.Panel1.Controls.Add($sysGrid)

    $tabs = New-Object System.Windows.Forms.TabControl
    $tabs.Dock = 'Fill'
    $tabDiag = New-Object System.Windows.Forms.TabPage; $tabDiag.Text = 'Diagnosis'
    $diagGrid = New-Grid @('#', 'Severity', 'Most likely cause', 'Evidence', 'Do this') @(20, 55, 200, 300, 300) $true
    $tabDiag.Controls.Add($diagGrid)
    $tabNeeds = New-Object System.Windows.Forms.TabPage; $tabNeeds.Text = 'What needs updating'
    $tabWhy = New-Object System.Windows.Forms.TabPage; $tabWhy.Text = 'Why it is not updating'
    $tabNotes = New-Object System.Windows.Forms.TabPage; $tabNotes.Text = 'Notes'
    $tabNet = New-Object System.Windows.Forms.TabPage; $tabNet.Text = '.NET removal'
    $netGrid = New-Grid @('Recommendation', 'Installed', 'Arch', 'Support', 'Used by', 'Verdict') @(110, 160, 45, 120, 240, 330) $true
    $tabNet.Controls.Add($netGrid)
    $needsGrid = New-Grid @('Severity', 'Component', 'Installed', 'Latest', 'Status', 'Action') @(55, 170, 150, 170, 150, 200) $true
    $whyGrid = New-Grid @('Severity', 'Area', 'Finding', 'Details', 'Recommended fix') @(55, 80, 200, 260, 260) $true
    $notesBox = New-Object System.Windows.Forms.TextBox
    $notesBox.Multiline = $true; $notesBox.ReadOnly = $true; $notesBox.ScrollBars = 'Vertical'; $notesBox.Dock = 'Fill'
    $notesBox.BackColor = [System.Drawing.Color]::White
    $tabNeeds.Controls.Add($needsGrid); $tabWhy.Controls.Add($whyGrid); $tabNotes.Controls.Add($notesBox)
    $tabInfra = New-Object System.Windows.Forms.TabPage; $tabInfra.Text = 'SCCM servers'
    $infraGrid = New-Grid @('Severity', 'Site', 'Server', 'Problem', 'Details', 'Fix') @(55, 45, 80, 220, 280, 280) $true
    $tabInfra.Controls.Add($infraGrid)
    if ($script:Infra) {
        foreach ($f in $script:Infra.Findings) { $n = $infraGrid.Rows.Add($f.Severity, $f.SiteCode, $f.Server, $f.Title, $f.Detail, $f.Fix); $infraGrid.Rows[$n].DefaultCellStyle.BackColor = Get-SevColor $f.Severity }
        $tabInfra.Text = "SCCM servers ($(@($script:Infra.Findings | Where-Object { @('Critical', 'High') -contains $_.Severity }).Count) critical/high)"
    }
    else { [void]$infraGrid.Rows.Add('', '', '', 'Not checked: run the analyzer with -SiteServer to check the SCCM servers.', '', '') }
    $tabs.TabPages.AddRange(@($tabDiag, $tabNeeds, $tabWhy, $tabNet, $tabInfra, $tabNotes))
    $split.Panel2.Controls.Add($tabs)

    $buttons = New-Object System.Windows.Forms.FlowLayoutPanel
    $buttons.Dock = 'Bottom'
    $buttons.Height = 42
    $buttons.FlowDirection = 'RightToLeft'
    $buttons.Padding = New-Object System.Windows.Forms.Padding(6)
    $btnClose = New-Object System.Windows.Forms.Button; $btnClose.Text = 'Close'; $btnClose.Width = 90
    $btnFolder = New-Object System.Windows.Forms.Button; $btnFolder.Text = 'Open report folder'; $btnFolder.Width = 140
    $btnReport = New-Object System.Windows.Forms.Button; $btnReport.Text = 'Open HTML report'; $btnReport.Width = 140
    $btnShowAll = New-Object System.Windows.Forms.CheckBox; $btnShowAll.Text = 'Show items that are already current'; $btnShowAll.AutoSize = $true
    $btnShowAll.Padding = New-Object System.Windows.Forms.Padding(0, 6, 20, 0)
    $buttons.Controls.AddRange(@($btnClose, $btnFolder, $btnReport, $btnShowAll))

    $ui.Net = $netGrid; $ui.NetTab = $tabNet; $ui.Diag = $diagGrid; $ui.Sys = $sysGrid; $ui.Needs = $needsGrid; $ui.Why = $whyGrid; $ui.Notes = $notesBox; $ui.ShowAll = $btnShowAll; $ui.Tabs = $tabs; $ui.NeedsTab = $tabNeeds
    $script:Ui = $ui

    foreach ($res in $Results) {
        $sum = Get-SystemSummary $res
        $i = $sysGrid.Rows.Add($sum.Computer, $sum.OS, $sum.Build, $sum.Windows, $sum.LatestKb, $sum.Reason, $sum.Support, $sum.DotNet, $sum.Critical, $sum.High)
        $sysGrid.Rows[$i].Tag = $res
        $sysGrid.Rows[$i].DefaultCellStyle.BackColor = Get-SevColor $sum.Worst
    }

    $fill = {
      try {
        $u = $script:Ui
        $u.Net.Rows.Clear(); $u.Diag.Rows.Clear(); $u.Needs.Rows.Clear(); $u.Why.Rows.Clear(); $u.Notes.Text = ''
        if ($u.Sys.SelectedRows.Count -eq 0) { return }
        $res = $u.Sys.SelectedRows[0].Tag
        if (-not $res) { return }
        $k = 0
        foreach ($d in $res.Diagnosis) {
            $k++
            $n = $u.Diag.Rows.Add([string]$k, $d.Severity, $d.Cause, $d.Evidence, $d.Action)
            $u.Diag.Rows[$n].DefaultCellStyle.BackColor = Get-SevColor $d.Severity
        }
        foreach ($f in $res.RecommendedFixes) {
            $n = $u.Diag.Rows.Add('', 'Repair', "Suggested repair: $($f.Name)", $f.Reason, '.\Repair\Invoke-UpdateHealthRepair.ps1 -Fix Recommended -AnalysisPath .\analysis.json (copy analysis.json from the report folder to the host)')
            $u.Diag.Rows[$n].DefaultCellStyle.BackColor = [System.Drawing.Color]::FromArgb(226, 239, 252)
        }
        if ($res.DotNetDeps) {
            $removable = 0
            foreach ($it in ($res.DotNetDeps.Items | Sort-Object { if ($_.Removable) { 0 } else { 1 } }, Kind)) {
                if ($it.Removable) { $removable++ }
                $users = @($it.Dependents | Where-Object { $_.Kind -ne 'Process' } | ForEach-Object { $_.Name } | Select-Object -Unique)
                $n = $u.Net.Rows.Add($it.Recommendation, ((Get-KindLabel $it.Kind) + ' ' + $it.Version), $it.Arch, $(if ($it.Eol) { 'Out of support' } else { 'Supported' }), (($users | Select-Object -First 5) -join ', '), $it.Verdict)
                $u.Net.Rows[$n].DefaultCellStyle.BackColor = $(if ($it.Removable -and ($it.Eol -or $it.Superseded)) { Get-SevColor 'Low' } elseif (-not $it.Removable) { Get-SevColor 'OK' } else { [System.Drawing.Color]::White })
            }
            $u.NetTab.Text = ".NET removal ($removable removable)"
        }
        else { $u.NetTab.Text = '.NET removal' }
        $items = @($res.Updates | Sort-Object { Get-SevRank $_.Severity })
        if (-not $u.ShowAll.Checked) { $items = @($items | Where-Object { $_.Severity -ne 'OK' }) }
        foreach ($x in $items) {
            $n = $u.Needs.Rows.Add($x.Severity, $x.Component, $x.Installed, $x.Latest, $x.Status, $x.Action)
            $u.Needs.Rows[$n].DefaultCellStyle.BackColor = Get-SevColor $x.Severity
        }
        $u.NeedsTab.Text = "What needs updating ($($items.Count))"
        foreach ($f in $res.Findings) {
            $n = $u.Why.Rows.Add($f.Severity, $f.Area, $f.Title, $f.Detail, $f.Fix)
            $u.Why.Rows[$n].DefaultCellStyle.BackColor = Get-SevColor $f.Severity
        }
        $lines = New-Object System.Collections.Generic.List[string]
        $lines.Add("Computer: $($res.ComputerName)    Collected: $(Fmt $res.CollectedAt)")
        $lines.Add("Report: $($res.ReportPath)")
        $lines.Add('')
        foreach ($nt in $res.Notes) { $lines.Add('- ' + $nt) }
        $u.Notes.Lines = $lines.ToArray()
      }
      catch { $script:GuiError = $_; Write-Warning "Results window: $($_.Exception.Message)" }
    }
    $sysGrid.Add_SelectionChanged($fill)
    $btnShowAll.Add_CheckedChanged($fill)
    $sysGrid.Add_CellDoubleClick({ $r = $script:Ui.Sys.SelectedRows; if ($r.Count -gt 0 -and $r[0].Tag) { Start-Process $r[0].Tag.ReportPath } })
    $btnReport.Add_Click({ $r = $script:Ui.Sys.SelectedRows; if ($r.Count -gt 0 -and $r[0].Tag) { Start-Process $r[0].Tag.ReportPath } })
    $btnFolder.Add_Click({ $r = $script:Ui.Sys.SelectedRows; if ($r.Count -gt 0 -and $r[0].Tag) { Start-Process 'explorer.exe' -ArgumentList ('"' + (Split-Path $r[0].Tag.ReportPath) + '"') } })
    $btnClose.Add_Click({ $form.Close() })

    $form.Controls.Add($split)
    $form.Controls.Add($header)
    $form.Controls.Add($buttons)
    $form.Add_Shown({
            $split.SplitterDistance = [int]($split.Height * 0.35)
            if ($script:Ui.Sys.Rows.Count -gt 0) { $script:Ui.Sys.Rows[0].Selected = $true; & $fill }
            $form.Activate()
            if ($GuiTestSeconds -gt 0) {
                foreach ($row in $script:Ui.Sys.Rows) { $row.Selected = $true; & $fill }
                $script:Ui.ShowAll.Checked = $true
                $script:Ui.ShowAll.Checked = $false
                $t = New-Object System.Windows.Forms.Timer
                $t.Interval = 1000 * $GuiTestSeconds
                $t.Add_Tick({ $form.Close() })
                $t.Start()
            }
        })
    $script:GuiError = $null
    [void]$form.ShowDialog()
    $form.Dispose()
    if ($GuiTestSeconds -gt 0) {
        if ($script:GuiError) { throw "Results window error: $($script:GuiError.Exception.Message)" }
        Write-Host "Results window test: OK ($($Results.Count) systems shown)"
    }
}

#endregion

#region Main --------------------------------------------------------------------------------

Write-Host "UpdateHealthKit analyzer (PowerShell) $AnalyzerVersion" -ForegroundColor Green
if (-not $OutputPath) { $OutputPath = Join-Path (Get-Location).Path 'UpdateHealthReports' }
New-Item -ItemType Directory -Path $OutputPath -Force | Out-Null
$OutputPath = (Resolve-Path -LiteralPath $OutputPath).ProviderPath

# Resolve bundles
$bundles = New-Object System.Collections.Generic.List[string]
function Expand-BundleZip([string]$Zip) {
    try {
        $dest = Join-Path (Join-Path $OutputPath '_extracted') ([IO.Path]::GetFileNameWithoutExtension($Zip))
        if (Test-Path -LiteralPath $dest) { Remove-Item -LiteralPath $dest -Recurse -Force }
        New-Item -ItemType Directory -Path $dest -Force | Out-Null
        [System.IO.Compression.ZipFile]::ExtractToDirectory($Zip, $dest)
        $found = @(Get-ChildItem -LiteralPath $dest -Filter 'collection.json' -Recurse -File)
        if ($found.Count -eq 0) { Write-Warning "No collection.json inside $Zip"; return $null }
        return $found[0].FullName
    }
    catch { Write-Warning "Could not extract ${Zip}: $($_.Exception.Message)"; return $null }
}
foreach ($raw in $InputPath) {
    $p = $null
    try { $p = (Resolve-Path -LiteralPath $raw -ErrorAction Stop).ProviderPath } catch { Write-Warning "Not found: $raw"; continue }
    if (Test-Path -LiteralPath $p -PathType Leaf) {
        if ($p -like '*.zip') { $j = Expand-BundleZip $p; if ($j) { $bundles.Add($j) } }
        elseif ((Split-Path $p -Leaf) -eq 'collection.json') { $bundles.Add($p) }
        else { Write-Warning "Unsupported file (expected .zip or collection.json): $p" }
    }
    else {
        $direct = Join-Path $p 'collection.json'
        if (Test-Path -LiteralPath $direct) { $bundles.Add($direct); continue }
        foreach ($f in @(Get-ChildItem -LiteralPath $p -Filter 'collection.json' -Recurse -File -ErrorAction SilentlyContinue)) {
            if ($f.FullName -notlike '*\_extracted\*') { $bundles.Add($f.FullName) }
        }
        foreach ($z in @(Get-ChildItem -LiteralPath $p -Filter '*.zip' -File -ErrorAction SilentlyContinue)) {
            $sibling = Join-Path $z.DirectoryName $z.BaseName
            if (Test-Path -LiteralPath (Join-Path $sibling 'collection.json')) { continue }
            $j = Expand-BundleZip $z.FullName; if ($j) { $bundles.Add($j) }
        }
    }
}
$bundles = @($bundles | Select-Object -Unique)
$siteOnly = (-not $InputPath) -and ($SiteServer -or $SiteHealthTestData)
if (-not $InputPath -and -not $siteOnly) { Write-Error 'Give -InputPath (collected bundles) and/or -SiteServer (to check the SCCM servers).'; exit 1 }
if ($bundles.Count -eq 0 -and -not $siteOnly) { Write-Error 'No collection.json found in the given input(s).'; exit 1 }
if ($siteOnly) { Write-Host 'No -InputPath: checking the SCCM servers only.' } else { Write-Host "Bundles to analyze: $($bundles.Count)" }

# Microsoft reference data
if ($siteOnly) { } elseif ($Offline) { Write-Host 'Offline mode: using cached Microsoft data only.' } else { Write-Host 'Downloading Microsoft release data...' }
if (-not $siteOnly) {
Read-WindowsReleaseHtml (Get-CachedText 'windows11-release-information.html' @($Win11Url)) 'Client'
Read-WindowsReleaseHtml (Get-CachedText 'windows10-release-information.html' @($Win10Url)) 'Client'
Read-WindowsReleaseHtml (Get-CachedText 'windows-server-release-information.html' $ServerUrls) 'Server'
Read-DotNetIndex
$clientRel = (@($script:WinReleases.Keys | Where-Object { $_ -like 'Client|*' } | ForEach-Object { $script:WinReleases[$_].Count }) | Measure-Object -Sum).Sum
$serverRel = (@($script:WinReleases.Keys | Where-Object { $_ -like 'Server|*' } | ForEach-Object { $script:WinReleases[$_].Count }) | Measure-Object -Sum).Sum
Write-Host ("  Windows client: {0} versions / {1} release builds; Windows Server: {2} versions / {3} release builds; .NET channels: {4}" -f
    @($script:WinVersions | Where-Object { $_.Family -eq 'Client' }).Count, $clientRel, @($script:WinVersions | Where-Object { $_.Family -eq 'Server' }).Count, $serverRel, $script:DotNetChannels.Count)
}

if ($SiteServer) {
    if ($SkipCertificateCheck) { [System.Net.ServicePointManager]::ServerCertificateValidationCallback = { $true } }
    foreach ($srv in ($SiteServer | Where-Object { $_ } | Select-Object -Unique)) {
        Write-Host "Connecting to SMS Provider $srv ($SccmConnection)..."
        Connect-SmsProvider $srv $(if (@($SiteServer).Count -eq 1) { $SiteCode } else { $null }) $SccmConnection $Credential
        $script:Sms.HierarchySites = @()
        if ($script:Sms.Connected) {
            try { $script:Sms.HierarchySites = @(Invoke-SmsQuery 'SELECT SiteCode FROM SMS_Site' | ForEach-Object { Get-SmsStr $_ 'SiteCode' }) } catch { }
        }
        else {
            Write-Warning "Could not connect to SCCM on $srv. $($script:Sms.Error)"
            Write-Warning 'The report will still be built without the SCCM-side checks for that site. See README > Troubleshooting > "RPC server is unavailable".'
        }
        $script:SmsList.Add($script:Sms)
    }
}
New-Item -ItemType Directory -Path $OutputPath -Force | Out-Null
if (($SiteServer -and -not $SkipSiteHealth) -or $SiteHealthTestData) {
    Write-Host ''
    Write-Host "Checking the SCCM servers (last $SiteHealthDays days$(if ($NoServerLogs) { ', no server logs' } else { '' }))..."
    try {
        $siteRaw = $(if ($SiteHealthTestData) { ConvertFrom-JsonText ([System.IO.File]::ReadAllText((Resolve-Path -LiteralPath $SiteHealthTestData).ProviderPath)) } else { Get-SiteHealthRaw $SiteHealthDays (-not $NoServerLogs) })
        $script:Infra = Invoke-SiteHealthAnalysis $siteRaw
        $infraHtml = Join-Path $OutputPath 'SccmInfrastructure.html'
        [System.IO.File]::WriteAllText($infraHtml, (Build-InfraReport $script:Infra), (New-Object System.Text.UTF8Encoding($false)))
        Export-InfraJson $script:Infra (Join-Path $OutputPath 'SccmInfrastructure.json')
        Write-Host ("  SCCM servers: {0} critical, {1} high, {2} medium problem(s) across {3}" -f @($script:Infra.Findings | Where-Object { $_.Severity -eq 'Critical' }).Count, @($script:Infra.Findings | Where-Object { $_.Severity -eq 'High' }).Count, @($script:Infra.Findings | Where-Object { $_.Severity -eq 'Medium' }).Count, (Plural @($script:Infra.Sites).Count 'site'))
        foreach ($f in ($script:Infra.Findings | Where-Object { (Get-SevRank $_.Severity) -le 1 } | Select-Object -First 12)) { Write-Host "    [$($f.Severity)] $($f.Title)" }
        Write-Host "  Report: $infraHtml"
    }
    catch {
        Write-Warning "SCCM server checks failed: $($_.Exception.Message) (line $($_.InvocationInfo.ScriptLineNumber))"
        Write-Host ($_.ScriptStackTrace -replace '(?m)^', '    ') -ForegroundColor DarkGray
        $script:Infra = $null
    }
}
if ($siteOnly) {
    if ($Open -and $script:Infra) { Start-Process (Join-Path $OutputPath 'SccmInfrastructure.html') }
    foreach ($n in $script:CacheNotes) { Write-Host "NOTE: $n" }
    if (-not $script:Infra) { exit 1 }
    exit 0
}

$results = New-Object System.Collections.Generic.List[object]
$failures = 0
foreach ($bundle in $bundles) {
    try {
        Write-Host ''
        Write-Host "Analyzing $bundle"
        $data = ConvertFrom-JsonText ([System.IO.File]::ReadAllText($bundle))
        $script:Sms = Select-SmsForHost (js $data 'Sccm.SiteCode')
        $res = Invoke-Analysis $data
        $res.BundlePath = $bundle
        $stamp = $(if ($res.CollectedAt) { $res.CollectedAt.ToString('yyyyMMdd-HHmmss', $Inv) } else { 'nodate' })
        $safeName = [string]$res.ComputerName; if (-not $safeName) { $safeName = 'UNKNOWN' }
        foreach ($bad in [IO.Path]::GetInvalidFileNameChars()) { $safeName = $safeName.Replace([string]$bad, '_') }
        $dir = Join-Path $OutputPath "${safeName}_$stamp"
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
        $html = Join-Path $dir 'UpdateHealthReport.html'
        $json = Join-Path $dir 'analysis.json'
        [System.IO.File]::WriteAllText($html, (Build-Report $res), (New-Object System.Text.UTF8Encoding($false)))
        Export-AnalysisJson $res $json
        $res.ReportPath = $html
        $res | Add-Member -NotePropertyName FullBuild -NotePropertyValue (js $data 'System.FullBuild') -Force
        $results.Add($res)
        Write-Host ("  {0}: Critical {1}, High {2}, Medium {3}, Low {4}" -f $res.ComputerName, (Get-SevCount $res 'Critical'), (Get-SevCount $res 'High'), (Get-SevCount $res 'Medium'), (Get-SevCount $res 'Low'))
        foreach ($f in ($res.Findings | Where-Object { (Get-SevRank $_.Severity) -le 1 } | Select-Object -First 8)) { Write-Host "    [$($f.Severity)] $($f.Title)" }
        foreach ($f in ($res.Findings | Where-Object { $_.Area -eq 'Analyzer' })) { Write-Warning "$($f.Title): $($f.Detail)" }
        Write-Host "  Report: $html"
    }
    catch {
        $failures++
        Write-Warning "ERROR analyzing ${bundle}: $($_.Exception.Message) (line $($_.InvocationInfo.ScriptLineNumber))"
    }
}

if ($results.Count -gt 1) {
    $index = Join-Path $OutputPath 'index.html'
    [System.IO.File]::WriteAllText($index, (Build-Index $results $OutputPath), (New-Object System.Text.UTF8Encoding($false)))
    Write-Host ''
    Write-Host "Summary: $index"
    if ($Open) { Start-Process $index }
}
elseif ($results.Count -eq 1 -and $Open) { Start-Process $results[0].ReportPath }

if ($results.Count -gt 0 -and $GuiTestSeconds -gt 0) { Show-ResultsWindow $results }
elseif ($results.Count -gt 0 -and -not $NoGui) {
    if (-not [Environment]::UserInteractive) { Write-Host 'Non-interactive session: results window skipped.' }
    elseif ([System.Threading.Thread]::CurrentThread.GetApartmentState() -ne 'STA') { Write-Warning 'Results window needs an STA session (run in Windows PowerShell without -MTA). Use the HTML report instead.' }
    else { Show-ResultsWindow $results }
}

foreach ($n in $script:CacheNotes) { Write-Host "NOTE: $n" }
if ($failures -gt 0) { exit 1 }

#endregion
