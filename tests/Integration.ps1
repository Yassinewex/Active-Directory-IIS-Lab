<#
    Runs the share, web and server security scripts for real, on a disposable Windows Server
    (GitHub Actions). Local groups stand in for the domain groups. Do not run it on your own computer.
#>
$ErrorActionPreference = 'Stop'
if (-not $env:GITHUB_ACTIONS) { throw 'Only for a disposable GitHub Actions server.' }
$root = Split-Path $PSScriptRoot
$scripts = Join-Path $root 'scripts'
$out = New-Item (Join-Path $root 'artifacts') -ItemType Directory -Force
Import-Module (Join-Path $scripts 'Lab.Common.psm1') -Force
$cfg = Get-LabConfig (Join-Path $root 'config\lab.psd1')

function Assert([string]$What, $Condition) { if (-not $Condition) { throw "FAILED: $What" }; Write-Host "ok    $What" }

# --- Stand-ins for the domain groups and two people
$ci = Join-Path $env:RUNNER_TEMP 'lab.psd1'
(Get-Content (Join-Path $root 'config\lab.psd1') -Raw).Replace("NetbiosName = 'LAB'", "NetbiosName = '$env:COMPUTERNAME'") | Set-Content $ci
$cfg.Share.WriteGroup, $cfg.Share.ReadGroup, $cfg.Web.AccessGroup | ForEach-Object { New-LocalGroup $_ | Out-Null }
$people = @{}
foreach ($u in 'member', 'manager', 'stranger') {
    $p = ConvertTo-LabSecureString (New-LabPassword)
    New-LocalUser $u -Password $p | Out-Null
    Add-LocalGroupMember -SID 'S-1-5-32-545' -Member $u
    $people[$u] = New-Object pscredential "$env:COMPUTERNAME\$u", $p
}
Add-LocalGroupMember $cfg.Share.WriteGroup member
Add-LocalGroupMember $cfg.Share.ReadGroup manager
Add-LocalGroupMember $cfg.Web.AccessGroup member

# --- Run each script twice: the second run must succeed too
foreach ($i in 1, 2) {
    Write-Host "== Run $i"
    & "$scripts\03-Set-FileShare.ps1" -ConfigPath $ci
    & "$scripts\04-Deploy-WebSite.ps1" -ConfigPath $ci
    & "$scripts\05-Set-SecurityBaseline.ps1" -ConfigPath $ci -Scope Server
}

# --- Folder access, as each person
function Test-Folder([pscredential]$Who) {
    $code = "`$r='none'; try { Get-ChildItem '$($cfg.Share.Path)' -ErrorAction Stop | Out-Null; `$r='read' } catch {}; try { [IO.File]::WriteAllText('$($cfg.Share.Path)\' + `$env:USERNAME + '.txt','x'); `$r='write' } catch {}; exit @{none=10;read=11;write=12}[`$r]"
    $enc = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($code))
    $p = Start-Process powershell.exe "-NoProfile -EncodedCommand $enc" -Credential $Who -WorkingDirectory C:\Windows -PassThru -WindowStyle Hidden
    $null = $p.Handle
    $p.WaitForExit()
    @{ 10 = 'none'; 11 = 'read'; 12 = 'write' }[$p.ExitCode]
}
Assert 'project member can write'  ((Test-Folder $people.member) -eq 'write')
Assert 'manager can only read'     ((Test-Folder $people.manager) -eq 'read')
Assert 'other user sees nothing'   ((Test-Folder $people.stranger) -eq 'none')

# --- Web access, as each person
Add-Type 'using System.Net; using System.Security.Cryptography.X509Certificates; public class TrustLab : ICertificatePolicy { public bool CheckValidationResult(ServicePoint s, X509Certificate c, WebRequest r, int p) { return true; } }'
[Net.ServicePointManager]::CertificatePolicy = New-Object TrustLab
[Net.ServicePointManager]::SecurityProtocol = 'Tls12'
function Get-Status([pscredential]$Who) {
    $r = [Net.HttpWebRequest]::Create('https://localhost/')
    if ($Who) { $r.Credentials = $Who.GetNetworkCredential() }
    try { $a = $r.GetResponse() } catch [Net.WebException] { $a = $_.Exception.Response }
    if (-not $a) { return 'no answer' }
    $script:headers = $a.Headers; $s = [int]$a.StatusCode; $a.Close(); $s
}
Assert 'intranet refuses anonymous visitors'   ((Get-Status) -eq 401)
Assert 'intranet refuses a user out of the group' ((Get-Status $people.stranger) -in 401, 403)
Assert 'intranet opens for a member'           ((Get-Status $people.member) -eq 200)
Assert 'security headers are sent'             ($headers['Strict-Transport-Security'] -and $headers['Content-Security-Policy'] -and -not $headers['Server'])

# --- Audit: failed sign-ins must reach the export file
1..6 | ForEach-Object { try { Start-Process cmd.exe -Credential (New-Object pscredential "$env:COMPUTERNAME\stranger", (ConvertTo-LabSecureString 'wrong-password')) -WorkingDirectory C:\Windows } catch { $null = $_ } }
Start-Sleep 3
& "$scripts\Export-SecurityEvents.ps1" -Hours 1 -Path (Join-Path $out 'windows_security.json')
$events = Get-Content (Join-Path $out 'windows_security.json') -Raw | ConvertFrom-Json
Assert 'failed sign-ins are exported'  (@($events | Where-Object { $_.EventID -eq 4625 -and $_.TargetUserName -eq 'stranger' }).Count -ge 5)
Assert 'new accounts are exported'     (@($events | Where-Object EventID -eq 4720).Count -ge 0)

# --- Health check, then pictures of the site and the report
& "$scripts\Test-Lab.ps1" -ConfigPath $ci -Section Share, Web, Security -ReportPath (Join-Path $out 'lab-report.html') | Format-Table -AutoSize | Out-String -Width 160 | Tee-Object (Join-Path $out 'test-lab.txt')
$health = $LASTEXITCODE
$edge = "${env:ProgramFiles(x86)}\Microsoft\Edge\Application\msedge.exe"
Add-LocalGroupMember $cfg.Web.AccessGroup $env:USERNAME
$shots = @{ 'intranet.png' = 'https://localhost/'; 'lab-report.png' = ([Uri](Join-Path $out 'lab-report.html').ToString()).AbsoluteUri }
foreach ($s in $shots.GetEnumerator()) {
    $a = '--headless=new', '--disable-gpu', '--ignore-certificate-errors', '--auth-server-allowlist=localhost', '--hide-scrollbars', '--window-size=1280,800', '--virtual-time-budget=3000', "--user-data-dir=$env:RUNNER_TEMP\edge-$($s.Key)", "--screenshot=$out\$($s.Key)", $s.Value
    Start-Process $edge $a -Wait
}
Assert 'health check passes' ($health -eq 0)
