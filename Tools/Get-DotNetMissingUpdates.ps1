<#
.SYNOPSIS
    Asks SCCM which servers are missing the latest .NET updates (.NET Framework cumulative updates
    and .NET / ASP.NET Core / Desktop runtime updates).

.DESCRIPTION
    Run on an admin PC that can reach your SMS Provider(s) (where the SCCM console works). Read-only:
    it only queries the site. It:

      1. Connects to each -SiteServer (DCOM first, then WinRM) and finds the site code.
      2. Lists the current .NET updates in SCCM: titles containing ".NET", not superseded, not expired.
      3. Pulls the compliance state of those updates for every server client
         (or only the members of -CollectionId).
      4. Reports, per server: how many current .NET updates it is missing, which KBs, how old the
         oldest one is, whether those updates are even deployed, and when the client was last active.

    Output (in -OutputPath):
      DotNetMissing_Servers_<time>.csv   one row per server
      DotNetMissing_Details_<time>.csv   one row per server + missing update
      DotNetMissing_<time>.html          the same as a report you can open or email
    It also prints a summary, and -Show opens the details in a grid window.

    "Missing" means the client's last software update scan reported the update as Required. A server
    that hasn't scanned recently, or has no SCCM client, can't be reported; servers with no .NET
    compliance data at all are listed as "No data" so they aren't mistaken for compliant.

.PARAMETER SiteServer
    SMS Provider server(s), usually your primary site server(s). With several sites, list each
    primary site's server: -SiteServer CM01, CM02. (With a CAS, give either the CAS alone or the
    primaries, not both, or servers are listed twice.)

.PARAMETER SiteCode
    Only needed if the site code can't be detected (one -SiteServer only).

.PARAMETER CollectionId
    Only check the members of this collection, e.g. -CollectionId ABC00042 (for example
    "All Servers - Production"). By default every client whose OS name contains "Server".

.PARAMETER IncludeWorkstations
    Check every client, not just servers.

.PARAMETER IncludeSuperseded
    Also count superseded .NET updates (normally only the current ones matter: the newest
    update includes the older fixes).

.PARAMETER Credential
    Account to connect with, if your current login has no SCCM rights.

.PARAMETER OutputPath
    Folder for the CSV/HTML files (default: Documents\DotNetMissing).

.PARAMETER Show
    Also open the details in Out-GridView.

.EXAMPLE
    .\Tools\Get-DotNetMissingUpdates.ps1 -SiteServer CM01

.EXAMPLE
    .\Tools\Get-DotNetMissingUpdates.ps1 -SiteServer CM01, CM02 -Show

    Two sites; opens a sortable grid as well as writing the files.

.EXAMPLE
    .\Tools\Get-DotNetMissingUpdates.ps1 -SiteServer CM01 -CollectionId ABC00042 -OutputPath \\fileserver\it\Reports

.NOTES
    Windows PowerShell 5.1. Needs read access to SCCM (any role that can see devices and software
    updates, e.g. Read-only Analyst). DCOM needs TCP 135 + dynamic RPC to the SMS Provider; WinRM
    needs TCP 5985. Part of UpdateHealthKit; sign it with Build\Build-UpdateHealthKit.ps1.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string[]]$SiteServer,
    [string]$SiteCode,
    [string]$CollectionId,
    [switch]$IncludeWorkstations,
    [switch]$IncludeSuperseded,
    [System.Management.Automation.PSCredential]$Credential,
    [string]$OutputPath = (Join-Path ([Environment]::GetFolderPath('MyDocuments')) 'DotNetMissing'),
    [switch]$Show
)

$ErrorActionPreference = 'Stop'
$Stamp = (Get-Date).ToString('yyyyMMdd-HHmmss')
$Now = Get-Date

function Connect-Site([string]$Server) {
    # Returns @{ Server; Session; Namespace; SiteCode; Protocol } or throws with the reasons.
    $errors = New-Object System.Collections.Generic.List[string]
    foreach ($proto in 'Dcom', 'Wsman') {
        try {
            $p = @{ ComputerName = $Server; SessionOption = (New-CimSessionOption -Protocol $proto); ErrorAction = 'Stop' }
            if ($Credential) { $p.Credential = $Credential }
            $s = New-CimSession @p
            $code = $SiteCode
            if (-not $code -or @($SiteServer).Count -gt 1) {
                $loc = @(Get-CimInstance -CimSession $s -Namespace 'root\sms' -ClassName SMS_ProviderLocation -ErrorAction Stop | Where-Object { $_.ProviderForLocalSite })
                if ($loc.Count -eq 0) { $loc = @(Get-CimInstance -CimSession $s -Namespace 'root\sms' -ClassName SMS_ProviderLocation -ErrorAction Stop) }
                $code = [string]$loc[0].SiteCode
            }
            return [pscustomobject]@{ Server = $Server; Session = $s; Namespace = "root\sms\site_$code"; SiteCode = $code; Protocol = $proto }
        }
        catch { $errors.Add("${proto}: $($_.Exception.Message.Trim())") }
    }
    throw ("Could not connect to $Server. " + ($errors -join ' | '))
}

function Invoke-Wql($Site, [string]$Query) {
    return @(Get-CimInstance -CimSession $Site.Session -Namespace $Site.Namespace -Query $Query -ErrorAction Stop)
}

function Get-DotNetKind([string]$Title) {
    if ($Title -match 'ASP\.NET Core') { return 'ASP.NET Core' }
    if ($Title -match '\.NET Framework' -and $Title -match 'Cumulative|Security and Quality Rollup|Security Only|Quality Rollup') { return '.NET Framework update' }
    if ($Title -match '\.NET Framework') { return '.NET Framework install/other' }
    if ($Title -match '\.NET (Core )?\d+\.\d+') { return '.NET runtime' }
    return '.NET other'
}

function Enc([string]$s) { return [System.Net.WebUtility]::HtmlEncode($s) }

# ---- Query every site --------------------------------------------------------------------------
$servers = @{}       # key: site|ResourceId -> server row
$updates = @{}       # key: site|CI_ID -> update info
$missing = New-Object System.Collections.Generic.List[object]
$installedCount = @{}
$siteNotes = New-Object System.Collections.Generic.List[string]

foreach ($srv in ($SiteServer | Select-Object -Unique)) {
    Write-Host "Connecting to $srv..." -ForegroundColor Cyan
    try { $site = Connect-Site $srv }
    catch { Write-Warning $_.Exception.Message; $siteNotes.Add($_.Exception.Message); continue }
    Write-Host "  site $($site.SiteCode) over $($site.Protocol)"
    try {
        # 1. Current .NET updates
        $q = "SELECT CI_ID, ArticleID, LocalizedDisplayName, DatePosted, IsDeployed, IsSuperseded, IsExpired, NumMissing, Severity FROM SMS_SoftwareUpdate WHERE LocalizedDisplayName LIKE '%.NET%' AND IsExpired = 0" + $(if ($IncludeSuperseded) { '' } else { ' AND IsSuperseded = 0' })
        $u = Invoke-Wql $site $q
        $u = @($u | Where-Object { $_.LocalizedDisplayName -notmatch 'Language Pack' })
        Write-Host "  $($u.Count) current .NET update(s) in the catalog"
        foreach ($x in $u) {
            $updates["$($site.SiteCode)|$($x.CI_ID)"] = [pscustomobject]@{
                CI_ID = $x.CI_ID; KB = $(if ($x.ArticleID) { "KB$($x.ArticleID)" } else { '' }); Title = $x.LocalizedDisplayName; Kind = (Get-DotNetKind $x.LocalizedDisplayName)
                Posted = $x.DatePosted; Deployed = [bool]$x.IsDeployed; Superseded = [bool]$x.IsSuperseded; Severity = $x.Severity
            }
        }
        if ($u.Count -eq 0) { $siteNotes.Add("Site $($site.SiteCode): no .NET updates in the SCCM catalog. Check that the .NET products (e.g. '.NET 8.0', '.NET Framework') are ticked under Products in the Software Update Point component, and that sync works."); continue }

        # 2. The machines to check
        $mq = 'SELECT ResourceId, Name, OperatingSystemNameandVersion, Client FROM SMS_R_System WHERE Client = 1' + $(if ($IncludeWorkstations) { '' } else { " AND OperatingSystemNameandVersion LIKE '%Server%'" })
        $machines = Invoke-Wql $site $mq
        if ($CollectionId) {
            $members = @{}
            foreach ($m in (Invoke-Wql $site "SELECT ResourceID FROM SMS_FullCollectionMembership WHERE CollectionID = '$($CollectionId -replace "'", "''")'")) { $members[[int]$m.ResourceID] = $true }
            if ($members.Count -eq 0) { $siteNotes.Add("Site $($site.SiteCode): collection $CollectionId has no members (or doesn't exist in this site)."); }
            $machines = @($machines | Where-Object { $members.ContainsKey([int]$_.ResourceId) })
        }
        Write-Host "  $($machines.Count) $(if ($IncludeWorkstations) { 'client(s)' } else { 'server client(s)' }) to check"
        $active = @{}
        try {
            foreach ($c in (Invoke-Wql $site 'SELECT ResourceID, LastActiveTime, ClientActiveStatus FROM SMS_CombinedDeviceResources WHERE IsClient = 1')) { $active[[int]$c.ResourceID] = $c }
        }
        catch { $siteNotes.Add("Site $($site.SiteCode): couldn't read client activity ($($_.Exception.Message.Trim())).") }
        foreach ($m in $machines) {
            $id = [int]$m.ResourceId
            $a = $active[$id]
            $servers["$($site.SiteCode)|$id"] = [pscustomobject]@{
                Site = $site.SiteCode; ResourceId = $id; Name = $m.Name; OS = ($m.OperatingSystemNameandVersion -replace '^Microsoft Windows NT ', '')
                LastActive = $(if ($a) { $a.LastActiveTime } else { $null }); ClientActive = $(if ($a) { $a.ClientActiveStatus -eq 1 } else { $null })
                Missing = 0; Installed = 0; NotDeployed = 0; KBs = (New-Object System.Collections.Generic.List[string]); Oldest = $null
            }
        }

        # 3. Compliance for those updates (2 = required/missing, 3 = installed)
        $ids = @($u | ForEach-Object { [int]$_.CI_ID })
        $n = 0
        for ($i = 0; $i -lt $ids.Count; $i += 40) {
            $batch = $ids[$i..([math]::Min($i + 40, $ids.Count) - 1)]
            $or = ($batch | ForEach-Object { "CI_ID = $_" }) -join ' OR '
            foreach ($r in (Invoke-Wql $site "SELECT MachineID, CI_ID, Status FROM SMS_UpdateComplianceStatus WHERE (Status = 2 OR Status = 3) AND ($or)")) {
                $key = "$($site.SiteCode)|$([int]$r.MachineID)"
                $s = $servers[$key]
                if (-not $s) { continue }
                $n++
                if ($r.Status -eq 3) { $s.Installed++; continue }
                $up = $updates["$($site.SiteCode)|$($r.CI_ID)"]
                $s.Missing++
                if (-not $up.Deployed) { $s.NotDeployed++ }
                if ($up.KB -and -not $s.KBs.Contains($up.KB)) { $s.KBs.Add($up.KB) }
                if ($up.Posted -and (-not $s.Oldest -or $up.Posted -lt $s.Oldest)) { $s.Oldest = $up.Posted }
                $missing.Add([pscustomobject]@{
                    Site = $site.SiteCode; Server = $s.Name; OS = $s.OS; KB = $up.KB; Update = $up.Title; Kind = $up.Kind
                    Posted = $(if ($up.Posted) { $up.Posted.ToString('yyyy-MM-dd') } else { '' }); DaysOld = $(if ($up.Posted) { [int]($Now - $up.Posted).TotalDays } else { $null })
                    Deployed = $(if ($up.Deployed) { 'Yes' } else { 'NO - not deployed' }); Severity = $up.Severity
                    LastActive = $(if ($s.LastActive) { $s.LastActive.ToString('yyyy-MM-dd HH:mm') } else { '' })
                })
            }
        }
        Write-Host "  $n compliance record(s) read"
    }
    catch { Write-Warning "Site $($site.SiteCode) on ${srv}: $($_.Exception.Message)"; $siteNotes.Add("Site $($site.SiteCode) on ${srv}: $($_.Exception.Message.Trim())") }
    finally { if ($site.Session) { Remove-CimSession $site.Session -ErrorAction SilentlyContinue } }
}

if ($servers.Count -eq 0) { Write-Warning 'No machines were checked.'; foreach ($n in $siteNotes) { Write-Warning $n }; exit 1 }

# ---- Summarize ---------------------------------------------------------------------------------
$rows = foreach ($s in $servers.Values) {
    $status = $(if ($s.Missing -gt 0) { 'Missing updates' } elseif ($s.Installed -gt 0) { 'Up to date' } else { 'No data' })
    $note = $(if ($status -eq 'No data') { 'No .NET compliance reported: no applicable .NET updates, or the client has not scanned' }
              elseif ($s.NotDeployed -gt 0) { "$($s.NotDeployed) of the missing update(s) are not deployed to anything" }
              elseif ($s.LastActive -and ($Now - $s.LastActive).TotalDays -gt 14) { 'Client not active for over 14 days' } else { '' })
    [pscustomobject]@{
        Site = $s.Site; Server = $s.Name; OS = $s.OS; Status = $status; Missing = $s.Missing; MissingKBs = ($s.KBs -join ', ')
        OldestMissingDays = $(if ($s.Oldest) { [int]($Now - $s.Oldest).TotalDays } else { $null }); NotDeployed = $s.NotDeployed; InstalledCurrent = $s.Installed
        LastActive = $(if ($s.LastActive) { $s.LastActive.ToString('yyyy-MM-dd HH:mm') } else { '' }); Note = $note
    }
}
$order = @{ 'Missing updates' = 0; 'No data' = 1; 'Up to date' = 2 }
$rows = @($rows | Sort-Object @{ Expression = { $order[$_.Status] } }, @{ Expression = { $_.Missing }; Descending = $true }, Server)
$details = @($missing | Sort-Object Server, @{ Expression = { $_.DaysOld }; Descending = $true })

New-Item -ItemType Directory -Path $OutputPath -Force | Out-Null
$csv1 = Join-Path $OutputPath "DotNetMissing_Servers_$Stamp.csv"
$csv2 = Join-Path $OutputPath "DotNetMissing_Details_$Stamp.csv"
$html = Join-Path $OutputPath "DotNetMissing_$Stamp.html"
$rows | Export-Csv -LiteralPath $csv1 -NoTypeInformation -Encoding UTF8
$details | Export-Csv -LiteralPath $csv2 -NoTypeInformation -Encoding UTF8

$cMissing = @($rows | Where-Object { $_.Status -eq 'Missing updates' }).Count
$cOk = @($rows | Where-Object { $_.Status -eq 'Up to date' }).Count
$cNone = @($rows | Where-Object { $_.Status -eq 'No data' }).Count
$byUpdate = @($details | Group-Object KB, Update | Sort-Object Count -Descending)

$sb = New-Object System.Text.StringBuilder
[void]$sb.Append('<!DOCTYPE html><html><head><meta charset="utf-8"><title>Servers missing .NET updates</title><style>body{font-family:Segoe UI,Arial,sans-serif;margin:24px;color:#1b2430}h1{margin:0 0 4px}h2{margin-top:28px;border-bottom:1px solid #d9dee5;padding-bottom:4px}.sub{color:#5b6573}.chips span{display:inline-block;margin:10px 8px 0 0;padding:6px 12px;border-radius:14px;background:#eef1f5}.chips b{font-size:18px;margin-right:6px}table{border-collapse:collapse;width:100%;font-size:13px}th,td{border:1px solid #d9dee5;padding:5px 7px;text-align:left;vertical-align:top}th{background:#f3f5f8}tr.miss td{background:#fdecec}tr.none td{background:#fff7e0}.small{font-size:12px;color:#5b6573}</style></head><body>')
[void]$sb.Append('<h1>Servers missing the latest .NET updates</h1><div class="sub">' + (Enc ("Sites: " + (($rows | ForEach-Object { $_.Site } | Select-Object -Unique) -join ', ') + " · generated $($Now.ToString('yyyy-MM-dd HH:mm'))" + $(if ($CollectionId) { " · collection $CollectionId" } else { '' }))) + '</div>')
[void]$sb.Append("<div class=`"chips`"><span><b>$cMissing</b>missing updates</span><span><b>$cNone</b>no data</span><span><b>$cOk</b>up to date</span></div>")
[void]$sb.Append('<h2>By server</h2><table><tr><th>Site</th><th>Server</th><th>OS</th><th>Status</th><th>Missing</th><th>Missing KBs</th><th>Oldest (days)</th><th>Last active</th><th>Note</th></tr>')
foreach ($r in $rows) {
    $cls = $(if ($r.Status -eq 'Missing updates') { ' class="miss"' } elseif ($r.Status -eq 'No data') { ' class="none"' } else { '' })
    [void]$sb.Append("<tr$cls><td>$(Enc $r.Site)</td><td>$(Enc $r.Server)</td><td class=`"small`">$(Enc $r.OS)</td><td>$(Enc $r.Status)</td><td>$($r.Missing)</td><td class=`"small`">$(Enc $r.MissingKBs)</td><td>$($r.OldestMissingDays)</td><td class=`"small`">$(Enc $r.LastActive)</td><td class=`"small`">$(Enc $r.Note)</td></tr>")
}
[void]$sb.Append('</table><h2>By update</h2><table><tr><th>Servers missing it</th><th>KB</th><th>Update</th><th>Deployed</th><th>Released</th></tr>')
foreach ($g in $byUpdate) {
    $f = $g.Group[0]
    [void]$sb.Append("<tr><td>$($g.Count)</td><td>$(Enc $f.KB)</td><td>$(Enc $f.Update)</td><td>$(Enc $f.Deployed)</td><td>$(Enc $f.Posted)</td></tr>")
}
[void]$sb.Append('</table>')
if ($siteNotes.Count -gt 0) { [void]$sb.Append('<h2>Notes</h2><ul>'); foreach ($n in $siteNotes) { [void]$sb.Append("<li class=`"small`">$(Enc $n)</li>") }; [void]$sb.Append('</ul>') }
[void]$sb.Append('<p class="small">"Missing" = the client''s last update scan reported it Required. "No data" = no .NET compliance from that server: nothing applicable, or it hasn''t scanned. "NO - not deployed" = the update exists in SCCM but isn''t in any deployment, so the server will never get it until you deploy it.</p></body></html>')
[System.IO.File]::WriteAllText($html, $sb.ToString(), (New-Object System.Text.UTF8Encoding($false)))

# ---- Console summary ---------------------------------------------------------------------------
Write-Host ''
Write-Host ("{0} server(s) missing current .NET updates, {1} with no data, {2} up to date." -f $cMissing, $cNone, $cOk) -ForegroundColor $(if ($cMissing) { 'Yellow' } else { 'Green' })
$rows | Where-Object { $_.Status -ne 'Up to date' } | Select-Object -First 40 Site, Server, Status, Missing, MissingKBs, OldestMissingDays, LastActive | Format-Table -AutoSize | Out-String -Width 220 | Write-Host
if ($byUpdate.Count) {
    Write-Host 'Most-missed updates:'
    foreach ($g in ($byUpdate | Select-Object -First 10)) { $f = $g.Group[0]; Write-Host ("  {0,4} server(s)  {1,-10} {2}{3}" -f $g.Count, $f.KB, $f.Update, $(if ($f.Deployed -ne 'Yes') { '   <-- NOT DEPLOYED' } else { '' })) }
}
foreach ($n in $siteNotes) { Write-Warning $n }
Write-Host ''
Write-Host "Servers: $csv1"
Write-Host "Details: $csv2"
Write-Host "Report:  $html"
if ($Show) { $details | Out-GridView -Title 'Servers missing current .NET updates' }
