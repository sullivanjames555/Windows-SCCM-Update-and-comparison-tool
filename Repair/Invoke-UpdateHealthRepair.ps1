<#
.SYNOPSIS
    Runs repairs on a host that isn't getting updates: Windows Update reset, SCCM client repair,
    servicing (DISM/SFC/disk cleanup), restart blockers, and removal of unused out-of-support .NET.

.DESCRIPTION
    Run this ON THE PROBLEM HOST, in an elevated Windows PowerShell 5.1 window, after the analyzer
    has told you what is wrong. The analyzer report lists the repairs it recommends for that host
    and the exact command to run.

    Safety:
      - It always prints the plan first, then asks "Are you sure?" once per repair (answer Y / N,
        or A for yes-to-all). Use -WhatIf to see the plan without being asked or changing anything.
        Use -Confirm:$false to run unattended (e.g. from an SCCM script).
      - It never restarts the computer. If a repair needs a restart it says so at the end.
      - Every action is logged to C:\ProgramData\UpdateHealthKit\Repair_<HOST>_<time>.log, and the
        results to a matching .json file.
      - Folders are renamed (*.bak-<time>), not deleted, so the Windows Update reset can be undone.

    Repairs (-Fix):
      WindowsUpdate    Stops the update services, renames SoftwareDistribution and catroot2, clears
                       failed BITS jobs, replaces a corrupt local Group Policy file (Registry.pol,
                       the cause of many SCCM scan failures), re-enables disabled update services,
                       starts everything again and asks the SCCM client for a new scan.
      SccmClient       Checks the WMI repository (salvages it if inconsistent), clears unused content
                       from the SCCM client cache, runs the client health check (CcmEval), restarts
                       the SMS Agent Host, requests full machine policy again and triggers policy,
                       scan and deployment evaluation. Runs ccmrepair.exe if the client is broken.
      Servicing        Frees disk space (component store cleanup, Delivery Optimization cache, old
                       temp files), then DISM /RestoreHealth and SFC /scannow. Can take 15-60
                       minutes. Skipped when a restart is already pending (DISM can't repair then).
      RestartBlockers  Turns off Fast Startup (with it on, "Shut down" never finishes pending
                       updates) and lists anything else that is blocking a restart.
      DotNet           Uninstalls .NET runtimes/SDKs that the analyzer marked safe to remove and that
                       are out of support or superseded. Needs -AnalysisPath. Re-checks on this host
                       that nothing has the runtime loaded before removing it.
      Recommended      Whatever the analyzer recommended for this host (needs -AnalysisPath).
      All              WindowsUpdate, SccmClient, Servicing, RestartBlockers (+ DotNet with -AnalysisPath).

.PARAMETER Fix
    One or more repairs to run (see above), e.g. -Fix WindowsUpdate,SccmClient
    Leave it out to just list the repairs (and the recommendations, with -AnalysisPath).

.PARAMETER AnalysisPath
    The analysis.json the analyzer wrote for THIS host (copy it next to this script). Needed for
    -Fix Recommended and -Fix DotNet.

.PARAMETER DismSource
    Repair source for DISM when the host can't download from Windows Update (common with SCCM/WSUS),
    e.g. -DismSource WIM:E:\sources\install.wim:1   (a mounted ISO of the same Windows version/build)

.PARAMETER LogPath
    Folder for the log and results (default C:\ProgramData\UpdateHealthKit).

.PARAMETER Force
    Run even if -AnalysisPath belongs to another computer name.

.EXAMPLE
    .\Repair\Invoke-UpdateHealthRepair.ps1 -AnalysisPath .\analysis.json

    Lists the repairs the analyzer recommended for this host, and changes nothing.

.EXAMPLE
    .\Repair\Invoke-UpdateHealthRepair.ps1 -Fix Recommended -AnalysisPath .\analysis.json -WhatIf

    Shows exactly what the recommended repairs would do, without asking or changing anything.

.EXAMPLE
    .\Repair\Invoke-UpdateHealthRepair.ps1 -Fix Recommended -AnalysisPath .\analysis.json

    Runs the recommended repairs, asking Y/N before each one.

.EXAMPLE
    .\Repair\Invoke-UpdateHealthRepair.ps1 -Fix WindowsUpdate,SccmClient

    Windows Update reset and SCCM client repair, asking before each.

.EXAMPLE
    .\Repair\Invoke-UpdateHealthRepair.ps1 -Fix Servicing -DismSource WIM:D:\sources\install.wim:1 -Confirm:$false

    Unattended servicing repair using a mounted ISO as the DISM source.

.NOTES
    Windows PowerShell 5.1, run as administrator. Sign it like the other scripts (Build\Build-UpdateHealthKit.ps1).
    After the repairs (and any restart they ask for), run the collector again and analyze the new bundle.
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [ValidateSet('WindowsUpdate', 'SccmClient', 'Servicing', 'RestartBlockers', 'DotNet', 'Recommended', 'All')]
    [string[]]$Fix,
    [string]$AnalysisPath,
    [string]$DismSource,
    [string]$LogPath = (Join-Path $env:ProgramData 'UpdateHealthKit'),
    [switch]$Force
)

$ErrorActionPreference = 'Continue'
$ProgressPreference = 'SilentlyContinue'
$RepairVersion = '1.0.0'
$Stamp = (Get-Date).ToString('yyyyMMdd-HHmmss')
$Computer = $env:COMPUTERNAME
$AllRepairs = @('WindowsUpdate', 'SccmClient', 'Servicing', 'RestartBlockers', 'DotNet')

#region Helpers ---------------------------------------------------------------------------

$script:Results = New-Object System.Collections.Generic.List[object]
$script:RestartNeeded = $false

function Write-Step([string]$Text) { Write-Host "  - $Text" }

function Add-Result([string]$Repair, [string]$Step, [string]$Outcome, [string]$Detail) {
    # Outcome: Done, Skipped, Failed, Info, Preview
    $script:Results.Add([pscustomobject]@{ Time = (Get-Date).ToString('s'); Repair = $Repair; Step = $Step; Outcome = $Outcome; Detail = $Detail })
    $color = switch ($Outcome) { 'Done' { 'Green' } 'Failed' { 'Red' } 'Skipped' { 'Yellow' } default { 'Gray' } }
    Write-Host ("    [{0}] {1}{2}" -f $Outcome, $Step, $(if ($Detail) { ": $Detail" } else { '' })) -ForegroundColor $color
}

function Test-Admin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    return (New-Object Security.Principal.WindowsPrincipal($id)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Invoke-Exe([string]$File, [string]$Arguments, [int]$TimeoutMinutes = 30) {
    # Runs a program hidden, waits, and returns its exit code and the last lines of its output.
    $out = [IO.Path]::GetTempFileName(); $err = [IO.Path]::GetTempFileName()
    try {
        $sp = @{ FilePath = $File; NoNewWindow = $true; PassThru = $true; RedirectStandardOutput = $out; RedirectStandardError = $err; ErrorAction = 'Stop' }
        if ($Arguments) { $sp.ArgumentList = $Arguments }
        $p = Start-Process @sp
        if (-not $p.WaitForExit($TimeoutMinutes * 60000)) { try { $p.Kill() } catch { }; return [pscustomobject]@{ ExitCode = -1; Output = "Timed out after $TimeoutMinutes minutes" } }
        $bytes = [IO.File]::ReadAllBytes($out) + [IO.File]::ReadAllBytes($err)
        $text = $(if ($bytes.Length -gt 1 -and ($bytes | Select-Object -First 200 | Where-Object { $_ -eq 0 }).Count -gt 10) { [Text.Encoding]::Unicode.GetString($bytes) } else { [Text.Encoding]::Default.GetString($bytes) })
        $lines = @($text -split "`r?`n" | ForEach-Object { $_.Trim() } | Where-Object { $_ -and $_ -notmatch '^\[=*\s*[\d.]+%' })
        return [pscustomobject]@{ ExitCode = $p.ExitCode; Output = (($lines | Select-Object -Last 6) -join ' | ') }
    }
    catch { return [pscustomobject]@{ ExitCode = -1; Output = $_.Exception.Message } }
    finally { Remove-Item $out, $err -Force -ErrorAction SilentlyContinue }
}

function Get-FreeGB {
    try { $d = Get-CimInstance Win32_LogicalDisk -Filter "DeviceID='$env:SystemDrive'" -ErrorAction Stop; return [math]::Round($d.FreeSpace / 1GB, 2) } catch { return $null }
}

function Test-SccmClient {
    $svc = Get-Service -Name CcmExec -ErrorAction SilentlyContinue
    return ($null -ne $svc)
}

function Invoke-CcmSchedule([string]$Id, [string]$Name, [string]$Repair) {
    try {
        Invoke-CimMethod -Namespace 'root\ccm' -ClassName SMS_Client -MethodName TriggerSchedule -Arguments @{ sScheduleID = $Id } -ErrorAction Stop | Out-Null
        Add-Result $Repair "Triggered: $Name" 'Done' $null
    }
    catch { Add-Result $Repair "Trigger: $Name" 'Failed' $_.Exception.Message }
}

function Stop-ServiceSafe([string]$Name, [string]$Repair) {
    $s = Get-Service -Name $Name -ErrorAction SilentlyContinue
    if (-not $s) { return $true }
    if ($s.Status -eq 'Stopped') { return $true }
    try {
        Stop-Service -Name $Name -Force -ErrorAction Stop -WarningAction SilentlyContinue
        $s.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(60))
        Add-Result $Repair "Stopped service $Name" 'Done' $null
        return $true
    }
    catch {
        # A stuck service: kill its process as a last resort (only for the update services we own here)
        try {
            $svcPid = (Get-CimInstance Win32_Service -Filter "Name='$Name'" -ErrorAction Stop).ProcessId
            $shared = @(Get-CimInstance Win32_Service -Filter "ProcessId=$svcPid" -ErrorAction Stop).Count
            if ($svcPid -and $shared -eq 1) { Stop-Process -Id $svcPid -Force -ErrorAction Stop; Start-Sleep -Seconds 3; Add-Result $Repair "Stopped service $Name (forced)" 'Done' $null; return $true }
        }
        catch { }
        Add-Result $Repair "Stop service $Name" 'Failed' $_.Exception.Message
        return $false
    }
}

function Start-ServiceSafe([string]$Name, [string]$Repair) {
    $s = Get-Service -Name $Name -ErrorAction SilentlyContinue
    if (-not $s) { return }
    try {
        if ($s.StartType -eq 'Disabled') { Set-Service -Name $Name -StartupType Manual -ErrorAction Stop; Add-Result $Repair "Service $Name was Disabled, set to Manual" 'Done' 'Group Policy or a script may disable it again; check if it reverts' }
        if ($s.Status -ne 'Running') { Start-Service -Name $Name -ErrorAction Stop; Add-Result $Repair "Started service $Name" 'Done' $null }
    }
    catch { Add-Result $Repair "Start service $Name" 'Failed' $_.Exception.Message }
}

function Rename-Aside([string]$Path, [string]$Repair) {
    if (-not (Test-Path -LiteralPath $Path)) { Add-Result $Repair "Rename $Path" 'Skipped' 'not present'; return }
    $new = "$Path.bak-$Stamp"
    try { Rename-Item -LiteralPath $Path -NewName (Split-Path $new -Leaf) -ErrorAction Stop; Add-Result $Repair "Renamed $Path" 'Done' "to $(Split-Path $new -Leaf) (delete it after updates work again)" }
    catch { Add-Result $Repair "Rename $Path" 'Failed' $_.Exception.Message }
}

function Test-InstallerBusy {
    $busy = New-Object System.Collections.Generic.List[string]
    try {
        $m = $null
        if ([System.Threading.Mutex]::TryOpenExisting('Global\_MSIExecute', [ref]$m)) { $busy.Add('Windows Installer is running an installation (Global\_MSIExecute)'); $m.Dispose() }
    }
    catch { }
    $names = @{ TiWorker = 'Windows Modules Installer (servicing)'; wusa = 'Windows Update Standalone Installer'; DismHost = 'DISM' }
    foreach ($p in @(Get-Process -Name TiWorker, wusa, DismHost -ErrorAction SilentlyContinue)) { $busy.Add("$($names[$p.Name]) $($p.Name) (PID $($p.Id)) is running") }
    return $busy
}

function Test-RestartPending {
    $r = New-Object System.Collections.Generic.List[string]
    if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') { $r.Add('servicing (CBS)') }
    if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') { $r.Add('Windows Update') }
    if (Test-Path "$env:windir\WinSxS\pending.xml") { $r.Add('pending.xml') }
    return $r
}

#endregion

#region Repairs ---------------------------------------------------------------------------
# Each repair has a Plan (text shown before asking) and a Run block.

$Plan = @{
    WindowsUpdate   = @(
        'Stop wuauserv, BITS and cryptsvc (skipped if an installation is running)',
        "Rename $env:windir\SoftwareDistribution and $env:windir\System32\catroot2 to *.bak-$Stamp (update history in Settings is cleared)",
        'Replace the local Group Policy file Registry.pol if it is corrupt, then gpupdate /target:computer /force',
        'Set wuauserv/BITS back to Manual if they are Disabled',
        'Start the services, remove failed BITS jobs, and trigger an SCCM update scan')
    SccmClient      = @(
        'Check the WMI repository; salvage it only if it reports inconsistent',
        'Delete unused content from the SCCM client cache (ccmcache); content in use is kept',
        'Run the client health check (CcmEval.exe)',
        'Restart the SMS Agent Host (CcmExec) service',
        'Request full machine policy again (SMS_Client.ResetPolicy 0) and trigger policy, scan and evaluation',
        'Run ccmrepair.exe only if the client WMI namespace is broken')
    Servicing       = @(
        'Skip if a restart is already pending (DISM cannot repair until then)',
        'Free space: DISM /StartComponentCleanup (keeps uninstall ability), Delivery Optimization cache, Windows\Temp files older than 7 days',
        'DISM /Online /Cleanup-Image /RestoreHealth' + $(if ($DismSource) { " /Source:$DismSource /LimitAccess" } else { ' (downloads from Windows Update; pass -DismSource if that is blocked)' }),
        'sfc /scannow')
    RestartBlockers = @(
        'Turn off Fast Startup (HiberbootEnabled = 0) on Windows 10/11',
        'List what is still blocking a restart (pending restart reasons, running installers, signed-in users); nothing is stopped')
    DotNet          = @(
        'For each .NET runtime/SDK the analyzer marked safe to remove and out of support or superseded:',
        '  check it is still installed and not loaded by a running process, then run its quiet uninstall from Programs and Features')
}

function Invoke-RepairWindowsUpdate {
    $R = 'WindowsUpdate'
    $busy = Test-InstallerBusy
    if ($busy.Count) { Add-Result $R 'Windows Update reset' 'Skipped' ("Windows is busy installing or servicing: " + ($busy -join '; ') + '. Try again when it finishes or after a restart.'); return }
    $ok = $true
    foreach ($s in 'wuauserv', 'bits', 'cryptsvc') { if (-not (Stop-ServiceSafe $s $R)) { $ok = $false } }
    if ($ok) {
        Rename-Aside (Join-Path $env:windir 'SoftwareDistribution') $R
        Rename-Aside (Join-Path $env:windir 'System32\catroot2') $R
    }
    else { Add-Result $R 'Rename SoftwareDistribution/catroot2' 'Skipped' 'a service would not stop' }

    $pol = Join-Path $env:windir 'System32\GroupPolicy\Machine\Registry.pol'
    if (Test-Path -LiteralPath $pol) {
        $bad = $false
        try {
            $fs = [IO.File]::Open($pol, 'Open', 'Read', 'ReadWrite')
            try { $hdr = New-Object byte[] 4; $n = $fs.Read($hdr, 0, 4); $bad = ($fs.Length -lt 8 -or $n -lt 4 -or [Text.Encoding]::ASCII.GetString($hdr) -ne 'PReg') } finally { $fs.Dispose() }
        }
        catch { $bad = $true }
        if ($bad) {
            Rename-Aside $pol $R
            $g = Invoke-Exe "$env:windir\System32\gpupdate.exe" '/target:computer /force' 10
            Add-Result $R 'gpupdate /target:computer /force' $(if ($g.ExitCode -eq 0) { 'Done' } else { 'Failed' }) $g.Output
        }
        else { Add-Result $R 'Registry.pol check' 'Info' 'header OK, left alone' }
    }
    else { Add-Result $R 'Registry.pol check' 'Info' 'no local policy file' }

    foreach ($s in 'cryptsvc', 'bits', 'wuauserv') { Start-ServiceSafe $s $R }
    try {
        Import-Module BitsTransfer -ErrorAction Stop
        $jobs = @(Get-BitsTransfer -AllUsers -ErrorAction Stop | Where-Object { $_.JobState -in 'Error', 'TransientError', 'Suspended' -and $_.DisplayName -notlike 'CCMDTS*' })
        foreach ($j in $jobs) { $j | Remove-BitsTransfer -ErrorAction SilentlyContinue }
        Add-Result $R 'Failed BITS jobs removed' 'Done' "$($jobs.Count) job(s) (SCCM content downloads left alone)"
    }
    catch { Add-Result $R 'Clear BITS jobs' 'Skipped' $_.Exception.Message }
    if (Test-SccmClient) {
        Invoke-CcmSchedule '{00000000-0000-0000-0000-000000000113}' 'Software Updates Scan Cycle' $R
        Invoke-CcmSchedule '{00000000-0000-0000-0000-000000000108}' 'Software Updates Deployment Evaluation' $R
    }
}

function Invoke-RepairSccmClient {
    $R = 'SccmClient'
    if (-not (Test-SccmClient)) { Add-Result $R 'SCCM client repair' 'Skipped' 'no SCCM client (CcmExec service) on this computer'; return }
    $v = Invoke-Exe "$env:windir\System32\wbem\winmgmt.exe" '/verifyrepository' 5
    if ($v.Output -match 'inconsistent') {
        $s = Invoke-Exe "$env:windir\System32\wbem\winmgmt.exe" '/salvagerepository' 10
        Add-Result $R 'WMI repository was inconsistent: salvaged' $(if ($s.ExitCode -eq 0) { 'Done' } else { 'Failed' }) $s.Output
    }
    else { Add-Result $R 'WMI repository check' 'Info' $v.Output }

    try {
        $ui = New-Object -ComObject UIResource.UIResourceMgr
        $cache = $ui.GetCacheInfo()
        $before = $cache.TotalSize - $cache.FreeSize
        $n = 0; $kept = 0
        foreach ($e in @($cache.GetCacheElements())) {
            try { $cache.DeleteCacheElement($e.CacheElementID); $n++ } catch { $kept++ }
        }
        $after = $cache.TotalSize - $cache.FreeSize
        Add-Result $R 'SCCM client cache cleared' 'Done' ("$n item(s) removed, $kept in use/kept; used {0} MB -> {1} MB of {2} MB" -f $before, $after, $cache.TotalSize)
    }
    catch { Add-Result $R 'Clear SCCM client cache' 'Failed' $_.Exception.Message }

    $nsOk = $true
    try { Get-CimInstance -Namespace 'root\ccm' -ClassName SMS_Client -ErrorAction Stop | Out-Null } catch { $nsOk = $false }
    $eval = Join-Path $env:windir 'CCM\CcmEval.exe'
    if (Test-Path $eval) { $e = Invoke-Exe $eval '' 15; Add-Result $R 'Client health check (CcmEval)' $(if ($e.ExitCode -eq 0) { 'Done' } else { 'Failed' }) "exit $($e.ExitCode); details in $env:windir\CCM\Logs\CcmEval.log" }
    if (-not $nsOk) {
        $rep = Join-Path $env:windir 'CCM\ccmrepair.exe'
        if (Test-Path $rep) { $x = Invoke-Exe $rep '' 30; Add-Result $R 'Client WMI namespace broken: ran ccmrepair.exe' $(if ($x.ExitCode -eq 0) { 'Done' } else { 'Failed' }) "exit $($x.ExitCode); repair continues in the background, see ccmsetup.log" }
        else { Add-Result $R 'Client WMI namespace broken' 'Failed' 'ccmrepair.exe not found; reinstall the client (ccmsetup.exe /forceinstall) from the site' }
        return
    }
    try {
        Restart-Service -Name CcmExec -Force -ErrorAction Stop -WarningAction SilentlyContinue
        (Get-Service CcmExec).WaitForStatus('Running', [TimeSpan]::FromSeconds(120))
        Add-Result $R 'Restarted SMS Agent Host (CcmExec)' 'Done' $null
        Start-Sleep -Seconds 45   # let the agent load its components before triggering actions
    }
    catch { Add-Result $R 'Restart CcmExec' 'Failed' $_.Exception.Message }
    try {
        Invoke-CimMethod -Namespace 'root\ccm' -ClassName SMS_Client -MethodName ResetPolicy -Arguments @{ uFlags = [uint32]0 } -ErrorAction Stop | Out-Null
        Add-Result $R 'Requested full machine policy again (ResetPolicy 0)' 'Done' $null
    }
    catch { Add-Result $R 'ResetPolicy' 'Failed' $_.Exception.Message }
    Invoke-CcmSchedule '{00000000-0000-0000-0000-000000000021}' 'Machine Policy Retrieval' $R
    Invoke-CcmSchedule '{00000000-0000-0000-0000-000000000022}' 'Machine Policy Evaluation' $R
    Invoke-CcmSchedule '{00000000-0000-0000-0000-000000000113}' 'Software Updates Scan Cycle' $R
    Invoke-CcmSchedule '{00000000-0000-0000-0000-000000000108}' 'Software Updates Deployment Evaluation' $R
    Invoke-CcmSchedule '{00000000-0000-0000-0000-000000000121}' 'Application Deployment Evaluation' $R
    try { (New-Object -ComObject Microsoft.CCM.UpdatesStore).RefreshServerComplianceState(); Add-Result $R 'Re-sent update compliance state to the site' 'Done' $null } catch { }
}

function Invoke-RepairServicing {
    $R = 'Servicing'
    $pending = Test-RestartPending
    if ($pending.Count) {
        $script:RestartNeeded = $true
        Add-Result $R 'Servicing repair' 'Skipped' ("a restart is pending (" + ($pending -join ', ') + "). Restart first, then run -Fix Servicing again; DISM can't repair the component store until then.")
        return
    }
    $busy = Test-InstallerBusy
    if ($busy.Count) { Add-Result $R 'Servicing repair' 'Skipped' ("Windows is busy installing or servicing: " + ($busy -join '; ')); return }
    $free0 = Get-FreeGB
    Write-Step 'Component store cleanup (a few minutes)...'
    $c = Invoke-Exe "$env:windir\System32\dism.exe" '/Online /Cleanup-Image /StartComponentCleanup /NoRestart' 60
    Add-Result $R 'DISM /StartComponentCleanup' $(if ($c.ExitCode -eq 0) { 'Done' } else { 'Failed' }) $c.Output
    if (Get-Command Delete-DeliveryOptimizationCache -ErrorAction SilentlyContinue) {
        try { Delete-DeliveryOptimizationCache -Force -ErrorAction Stop | Out-Null; Add-Result $R 'Delivery Optimization cache cleared' 'Done' $null } catch { Add-Result $R 'Delivery Optimization cache' 'Failed' $_.Exception.Message }
    }
    $cut = (Get-Date).AddDays(-7); $n = 0
    foreach ($f in @(Get-ChildItem -LiteralPath (Join-Path $env:windir 'Temp') -File -Recurse -Force -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTime -lt $cut })) {
        try { Remove-Item -LiteralPath $f.FullName -Force -ErrorAction Stop; $n++ } catch { }
    }
    Add-Result $R 'Old Windows\Temp files removed' 'Done' "$n file(s)"
    Add-Result $R 'Free space on system drive' 'Info' "$free0 GB -> $(Get-FreeGB) GB"

    Write-Step 'DISM /RestoreHealth (10-30 minutes)...'
    $dargs = '/Online /Cleanup-Image /RestoreHealth /NoRestart' + $(if ($DismSource) { " /Source:$DismSource /LimitAccess" } else { '' })
    $d = Invoke-Exe "$env:windir\System32\dism.exe" $dargs 90
    $hint = $(if ($d.ExitCode -eq -2146498529 -or $d.Output -match '0x800f081f|source files could not be found') { ' The repair files could not be downloaded: run again with -DismSource WIM:<ISO drive>:\sources\install.wim:<index> from the same Windows version.' } else { '' })
    Add-Result $R 'DISM /RestoreHealth' $(if ($d.ExitCode -eq 0) { 'Done' } elseif ($d.ExitCode -eq 3010) { 'Done' } else { 'Failed' }) ("exit $($d.ExitCode): $($d.Output)$hint")
    if ($d.ExitCode -eq 3010) { $script:RestartNeeded = $true }

    Write-Step 'sfc /scannow (5-15 minutes)...'
    $s = Invoke-Exe "$env:windir\System32\sfc.exe" '/scannow' 60
    $sfcText = $(switch ($s.ExitCode) { 0 { 'no integrity violations, or all repaired' } 1 { 'found and repaired corrupt files' } default { "exit $($s.ExitCode); see $env:windir\Logs\CBS\CBS.log" } })
    Add-Result $R 'sfc /scannow' $(if ($s.ExitCode -in 0, 1) { 'Done' } else { 'Failed' }) $sfcText
    if ((Test-RestartPending).Count) { $script:RestartNeeded = $true }
}

function Invoke-RepairRestartBlockers {
    $R = 'RestartBlockers'
    $os = Get-CimInstance Win32_OperatingSystem -ErrorAction SilentlyContinue
    $key = 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Power'
    if ($os -and $os.ProductType -eq 1) {
        $hb = (Get-ItemProperty -Path $key -Name HiberbootEnabled -ErrorAction SilentlyContinue).HiberbootEnabled
        if ($hb -eq 1) {
            try { Set-ItemProperty -Path $key -Name HiberbootEnabled -Value 0 -Type DWord -ErrorAction Stop; Add-Result $R 'Fast Startup turned off' 'Done' 'Shut down now fully restarts Windows, so pending updates can finish' }
            catch { Add-Result $R 'Turn off Fast Startup' 'Failed' $_.Exception.Message }
        }
        else { Add-Result $R 'Fast Startup' 'Info' 'already off' }
    }
    else { Add-Result $R 'Fast Startup' 'Skipped' 'server OS (no Fast Startup)' }
    $pending = Test-RestartPending
    if ($pending.Count) { $script:RestartNeeded = $true; Add-Result $R 'Restart pending' 'Info' ($pending -join ', ') }
    $busy = Test-InstallerBusy
    if ($busy.Count) { Add-Result $R 'Still running (not stopped)' 'Info' (($busy -join '; ') + '. Stopping an installer mid-way can break the product; let it finish or restart.') }
    try {
        $q = (& quser 2>$null) | Select-Object -Skip 1
        if ($q) { Add-Result $R 'Signed-in users (a restart will sign them out)' 'Info' ((@($q | ForEach-Object { ($_ -replace '^\s*>?', '' -split '\s+')[0] }) -join ', ')) }
    }
    catch { }
}

function Find-DotNetUninstall([string]$Kind, [string]$Version, [string]$Arch) {
    $ver = [regex]::Escape($Version)
    $pattern = switch ($Kind) {
        'Runtime' { "\.NET( Core)? Runtime.*$ver|\.NET $ver.*Runtime" }
        'AspNetCore' { "ASP\.NET Core.*$ver" }
        'WindowsDesktop' { "Desktop Runtime.*$ver" }
        'SDK' { "SDK.*$ver" }
    }
    $hits = @()
    foreach ($root in 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall') {
        foreach ($k in @(Get-ChildItem -LiteralPath $root -ErrorAction SilentlyContinue)) {
            $p = Get-ItemProperty -LiteralPath $k.PSPath -ErrorAction SilentlyContinue
            if ($p.DisplayName -and $p.DisplayName -match $pattern -and $p.DisplayName -notmatch 'Hosting|Bundle' -and ($p.QuietUninstallString -or $p.UninstallString)) { $hits += $p }
        }
    }
    $a = @($hits | Where-Object { $_.DisplayName -match "\($Arch\)" })
    if ($a.Count) { return $a[0] }
    if ($hits.Count) { return $hits[0] }
    return $null
}

function Invoke-RepairDotNet {
    $R = 'DotNet'
    if (-not $script:Analysis) { Add-Result $R '.NET removal' 'Skipped' 'needs -AnalysisPath (the analysis.json for this host)'; return }
    $todo = @($script:Analysis.DotNetDependencies.Installs | Where-Object { $_.Removable -and ($_.OutOfSupport -or $_.SupersededBy) -and $_.Recommendation -notmatch '^(Keep|Optional)' })
    if ($todo.Count -eq 0) { Add-Result $R '.NET removal' 'Info' 'the analysis lists no .NET installs that are both safe and worth removing'; return }
    $loaded = @{}
    foreach ($p in @(Get-Process -ErrorAction SilentlyContinue)) {
        try { foreach ($m in $p.Modules) { if ($m.FileName -match '\\shared\\(Microsoft\.\w+\.App)\\([^\\]+)\\') { $loaded["$($Matches[1])|$($Matches[2])"] = "$($p.Name) (PID $($p.Id))" } } } catch { }
    }
    $fwName = @{ Runtime = 'Microsoft.NETCore.App'; AspNetCore = 'Microsoft.AspNetCore.App'; WindowsDesktop = 'Microsoft.WindowsDesktop.App' }
    foreach ($i in $todo) {
        $label = "$($i.Kind) $($i.Version) ($($i.Arch))"
        if ($i.Kind -ne 'SDK' -and $loaded.ContainsKey("$($fwName[$i.Kind])|$($i.Version)")) { Add-Result $R "Remove $label" 'Skipped' ("in use right now by " + $loaded["$($fwName[$i.Kind])|$($i.Version)"]); continue }
        $e = Find-DotNetUninstall $i.Kind $i.Version $i.Arch
        if (-not $e) { Add-Result $R "Remove $label" 'Skipped' 'not in Programs and Features on this computer (already removed, or installed by another product: remove it through that product)'; continue }
        $cmd = $(if ($e.QuietUninstallString) { $e.QuietUninstallString } else { $e.UninstallString })
        if ($cmd -match '^\s*"?([^"]+?\.exe)"?\s*(.*)$') { $exe = $Matches[1]; $uArgs = $Matches[2] } else { Add-Result $R "Remove $label" 'Failed' "can't read uninstall command: $cmd"; continue }
        if ($exe -match 'msiexec') { $uArgs = ($uArgs -replace '/I\{', '/X{') + ' /qn /norestart' }
        elseif (-not $e.QuietUninstallString) { $uArgs = "$uArgs /uninstall /quiet /norestart" }
        elseif ($uArgs -notmatch 'norestart') { $uArgs = "$uArgs /norestart" }
        $x = Invoke-Exe $exe $uArgs.Trim() 20
        if ($x.ExitCode -eq 3010) { $script:RestartNeeded = $true }
        Add-Result $R "Remove $label" $(if ($x.ExitCode -in 0, 3010, 1641) { 'Done' } else { 'Failed' }) "'$($e.DisplayName)' exit $($x.ExitCode)"
    }
}

#endregion

#region Main ------------------------------------------------------------------------------

Write-Host "UpdateHealthKit repair $RepairVersion on $Computer" -ForegroundColor Cyan

$script:Analysis = $null
$recommended = @()
if ($AnalysisPath) {
    try {
        $script:Analysis = Get-Content -LiteralPath $AnalysisPath -Raw -ErrorAction Stop | ConvertFrom-Json
        $for = [string]$script:Analysis.ComputerName
        if ($for -and $for -ne $Computer) {
            $msg = "$AnalysisPath is the analysis of $for, not this computer ($Computer)."
            if (-not $Force) { Write-Error "$msg Use the analysis.json for this computer, or -Force."; exit 2 }
            Write-Warning $msg
        }
        $recommended = @($script:Analysis.RecommendedFixes)
    }
    catch { Write-Error "Could not read ${AnalysisPath}: $($_.Exception.Message)"; exit 2 }
}

if (-not $Fix) {
    Write-Host ''
    Write-Host 'Available repairs (run with -Fix <name>[,<name>]; add -WhatIf to preview):'
    foreach ($k in $AllRepairs) { Write-Host "  $k"; foreach ($l in $Plan[$k]) { Write-Host "      $l" -ForegroundColor Gray } }
    if ($script:Analysis) {
        Write-Host ''
        if ($recommended.Count) {
            Write-Host "Recommended for $Computer by the analysis of the bundle collected $($script:Analysis.CollectedAt):" -ForegroundColor Cyan
            foreach ($r in $recommended) { Write-Host "  $($r.Name): $($r.Reason)" }
            Write-Host ''
            Write-Host "  .\Repair\Invoke-UpdateHealthRepair.ps1 -Fix Recommended -AnalysisPath `"$AnalysisPath`""
        }
        else { Write-Host 'The analysis recommends no repairs for this computer.' -ForegroundColor Green }
    }
    exit 0
}

$selected = New-Object System.Collections.Generic.List[string]
foreach ($f in $Fix) {
    switch ($f) {
        'All' { foreach ($k in 'WindowsUpdate', 'SccmClient', 'Servicing', 'RestartBlockers') { $selected.Add($k) }; if ($script:Analysis) { $selected.Add('DotNet') } }
        'Recommended' {
            if (-not $script:Analysis) { Write-Error '-Fix Recommended needs -AnalysisPath <analysis.json for this computer>.'; exit 2 }
            foreach ($r in $recommended) { $selected.Add([string]$r.Name) }
        }
        default { $selected.Add($f) }
    }
}
# Run in a fixed, sensible order: free the update stack first, then the client, then servicing
$order = @('RestartBlockers', 'WindowsUpdate', 'SccmClient', 'Servicing', 'DotNet')
$selected = @($order | Where-Object { $selected -contains $_ })
if ($selected.Count -eq 0) { Write-Host 'Nothing to do: the analysis recommends no repairs for this computer.' -ForegroundColor Green; exit 0 }

$preview = [bool]$WhatIfPreference
if (-not $preview -and -not (Test-Admin)) { Write-Error 'Run this from an elevated (Run as administrator) PowerShell window.'; exit 2 }

$logFile = $null; $transcript = $false
if (-not $preview) {
    try {
        New-Item -ItemType Directory -Path $LogPath -Force -ErrorAction Stop | Out-Null
        $logFile = Join-Path $LogPath "Repair_${Computer}_$Stamp.log"
        Start-Transcript -Path $logFile -ErrorAction Stop | Out-Null; $transcript = $true
    }
    catch { Write-Warning "Could not start the log in ${LogPath}: $($_.Exception.Message)" }
}

Write-Host ''
Write-Host "Plan for $Computer$(if ($preview) { ' (preview only: nothing will be changed)' } else { '' }):" -ForegroundColor Cyan
foreach ($k in $selected) {
    $why = @($recommended | Where-Object { $_.Name -eq $k } | ForEach-Object { $_.Reason }) | Select-Object -First 1
    Write-Host "  $k$(if ($why) { "  (recommended: $why)" } else { '' })" -ForegroundColor White
    foreach ($l in $Plan[$k]) { Write-Host "      $l" -ForegroundColor Gray }
}
Write-Host '  The computer will NOT be restarted.' -ForegroundColor Gray

foreach ($k in $selected) {
    Write-Host ''
    if (-not $PSCmdlet.ShouldProcess($Computer, "$k repair: " + ($Plan[$k] -join '; '))) {
        Add-Result $k "$k repair" $(if ($preview) { 'Preview' } else { 'Skipped' }) $(if ($preview) { 'not run (-WhatIf)' } else { 'you answered No' })
        continue
    }
    Write-Host "$k" -ForegroundColor Cyan
    try {
        switch ($k) {
            'WindowsUpdate' { Invoke-RepairWindowsUpdate }
            'SccmClient' { Invoke-RepairSccmClient }
            'Servicing' { Invoke-RepairServicing }
            'RestartBlockers' { Invoke-RepairRestartBlockers }
            'DotNet' { Invoke-RepairDotNet }
        }
    }
    catch { Add-Result $k "$k repair" 'Failed' "$($_.Exception.Message) (line $($_.InvocationInfo.ScriptLineNumber))" }
}

if ((Test-RestartPending).Count) { $script:RestartNeeded = $true }
Write-Host ''
$done = @($script:Results | Where-Object { $_.Outcome -eq 'Done' }).Count
$failedSteps = @($script:Results | Where-Object { $_.Outcome -eq 'Failed' })
Write-Host ("Finished: {0} step(s) done, {1} failed." -f $done, $failedSteps.Count) -ForegroundColor $(if ($failedSteps.Count) { 'Yellow' } else { 'Green' })
foreach ($f in $failedSteps) { Write-Host "  FAILED  $($f.Repair): $($f.Step) - $($f.Detail)" -ForegroundColor Red }
if ($script:RestartNeeded) { Write-Host 'A restart is needed to finish. Restart when convenient (this script never restarts on its own).' -ForegroundColor Yellow }
if (-not $preview) { Write-Host 'Next: after any restart, run the collector again and analyze the new bundle to confirm.' }

if (-not $preview) {
    $out = [ordered]@{ Computer = $Computer; Version = $RepairVersion; Started = $Stamp; Finished = (Get-Date).ToString('s'); Repairs = $selected; RestartNeeded = $script:RestartNeeded; Steps = $script:Results }
    try {
        $jsonFile = Join-Path $LogPath "Repair_${Computer}_$Stamp.json"
        [IO.File]::WriteAllText($jsonFile, ($out | ConvertTo-Json -Depth 5), (New-Object Text.UTF8Encoding($false)))
        Write-Host "Results: $jsonFile"
    }
    catch { }
    if ($transcript) { try { Stop-Transcript | Out-Null } catch { } ; Write-Host "Log: $logFile" }
}
if ($failedSteps.Count) { exit 1 }
exit 0

#endregion
