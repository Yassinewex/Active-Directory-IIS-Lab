<#
.SYNOPSIS
    Checks that the lab works and writes an HTML report. Changes nothing.
.DESCRIPTION
    Exit code: 0 when every check passes, 1 otherwise.
.EXAMPLE
    .\Test-Lab.ps1
.EXAMPLE
    .\Test-Lab.ps1 -Section Share, Web
#>
[CmdletBinding()]
param(
    [string]$ConfigPath = (Join-Path $PSScriptRoot '..\config\lab.psd1'),
    [ValidateSet('Domain', 'Directory', 'Share', 'Web', 'Security')][string[]]$Section = @('Domain', 'Directory', 'Share', 'Web', 'Security'),
    [string]$ReportPath = '.\lab-report.html'
)
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'Lab.Common.psm1') -Force
Assert-LabAdministrator
$cfg = Get-LabConfig -Path $ConfigPath
$domain = $cfg.Domain.Name
$nb = $cfg.Domain.NetbiosName
$rootDN = "OU=$($cfg.Directory.RootOU),$(ConvertTo-LabDomainDN $domain)"

function Test-LabAudit([string]$Guid) {
    # The backup file has a numeric column: 3 means success and failure, in every Windows language.
    $line = $script:auditBackup | Where-Object { $_ -like "*$Guid*" } | Select-Object -First 1
    [bool]$line -and $line.Split(',')[-1].Trim() -eq '3'
}
$tmp = Join-Path ([IO.Path]::GetTempPath()) "$([guid]::NewGuid()).csv"
auditpol /backup /file:$tmp | Out-Null
$auditBackup = if (Test-Path $tmp) { Get-Content $tmp; Remove-Item $tmp } else { @() }

$checks = [ordered]@{
    Domain = [ordered]@{
        'Server is a domain controller'          = { Test-LabDomainController }
        'Directory services are running'         = { @(Get-Service NTDS, DNS, Netlogon, Kdc, ADWS | Where-Object Status -ne 'Running').Count -eq 0 }
        'Domain name resolves'                   = { [bool](Resolve-DnsName $domain -Type A) }
        'Clients can find the domain controller' = { [bool](Resolve-DnsName "_ldap._tcp.dc._msdcs.$domain" -Type SRV | Where-Object Type -eq 'SRV') }
        'SYSVOL and NETLOGON are shared'         = { @(Get-SmbShare -Name SYSVOL, NETLOGON).Count -eq 2 }
    }
    Directory = [ordered]@{
        'Organizational units exist'                    = { @(Get-ADOrganizationalUnit -Filter * -SearchBase $rootDN).Count -ge $cfg.Directory.ChildOUs.Count + 1 }
        'Organizational units are protected'            = { @(Get-ADOrganizationalUnit -Filter * -SearchBase $rootDN -Properties ProtectedFromAccidentalDeletion | Where-Object { -not $_.ProtectedFromAccidentalDeletion }).Count -eq 0 }
        'Role groups are inside resource groups'        = { foreach ($g in $cfg.Directory.ResourceGroups) { $in = (Get-ADGroupMember $g.Name).SamAccountName; foreach ($m in $g.Members) { if ($m -notin $in) { return $false } } }; $true }
        'No user placed directly in a resource group'   = { foreach ($g in $cfg.Directory.ResourceGroups) { if (Get-ADGroupMember $g.Name | Where-Object objectClass -eq 'user') { return $false } }; $true }
        'Every project user has a role group'           = { @(Get-ADUser -Filter * -SearchBase $rootDN -Properties MemberOf | Where-Object { -not ($_.MemberOf -match '^CN=GG_') }).Count -eq 0 }
    }
    Share = [ordered]@{
        'Folder does not inherit permissions'        = { (Get-Acl -LiteralPath $cfg.Share.Path).AreAccessRulesProtected }
        'Write group has Modify'                     = { [bool]((Get-Acl -LiteralPath $cfg.Share.Path).Access | Where-Object { $_.IdentityReference -eq "$nb\$($cfg.Share.WriteGroup)" -and $_.FileSystemRights -match 'Modify' }) }
        'Read group has Read only'                   = { $r = @((Get-Acl -LiteralPath $cfg.Share.Path).Access | Where-Object IdentityReference -eq "$nb\$($cfg.Share.ReadGroup)"); $r.Count -eq 1 -and $r[0].FileSystemRights -notmatch 'Modify|FullControl|Write' }
        'Local users have no access'                 = { $u = Resolve-LabAccount 'S-1-5-32-545'; -not ((Get-Acl -LiteralPath $cfg.Share.Path).Access | Where-Object IdentityReference -eq $u) }
        'Share is encrypted'                         = { (Get-SmbShare -Name $cfg.Share.Name).EncryptData }
        'Share hides what a person cannot open'      = { "$((Get-SmbShare -Name $cfg.Share.Name).FolderEnumerationMode)" -eq 'AccessBased' }
    }
    Web = [ordered]@{
        'Intranet site is started'                = { Import-Module WebAdministration; (Get-Website -Name $cfg.Web.SiteName).State -eq 'Started' }
        'HTTPS certificate is valid for 30 days'  = { Import-Module WebAdministration; $h = (Get-WebBinding -Name $cfg.Web.SiteName -Protocol https).certificateHash; (Get-Item "Cert:\LocalMachine\My\$h").NotAfter -gt (Get-Date).AddDays(30) }
        'HTTP redirects to HTTPS'                 = { $r = [Net.HttpWebRequest]::Create('http://localhost/'); $r.AllowAutoRedirect = $false; $a = $r.GetResponse(); try { [int]$a.StatusCode -eq 301 -and $a.Headers['Location'] -like 'https://*' } finally { $a.Close() } }
        'Anonymous access is refused'             = { Import-Module WebAdministration; -not (Get-WebConfigurationProperty -PSPath 'IIS:\' -Location $cfg.Web.SiteName -Filter /system.webServer/security/authentication/anonymousAuthentication -Name enabled).Value }
        'Only the access group is allowed'        = { Import-Module WebAdministration; $r = @(Get-WebConfiguration -PSPath 'IIS:\' -Location $cfg.Web.SiteName -Filter '/system.webServer/security/authorization/add'); $r.Count -eq 1 -and $r[0].roles -eq "$nb\$($cfg.Web.AccessGroup)" }
    }
    Security = [ordered]@{
        'SMBv1 is off'                        = { -not (Get-SmbServerConfiguration).EnableSMB1Protocol }
        'SMB signing is required'             = { (Get-SmbServerConfiguration).RequireSecuritySignature }
        'Print spooler is off'                = { -not (Get-Service Spooler -ErrorAction SilentlyContinue | Where-Object Status -eq 'Running') }
        'Sign-ins and changes are audited'    = { foreach ($a in $cfg.Security.AuditSubcategories) { if (-not (Test-LabAudit $a.Guid)) { return $false } }; $true }
    }
}
if (Test-LabDomainController) {
    $checks.Security['Password policy is applied'] = { $p = Get-ADDefaultDomainPasswordPolicy; $p.MinPasswordLength -ge $cfg.Security.MinPasswordLength -and $p.LockoutThreshold -eq $cfg.Security.LockoutThreshold }
    $checks.Security['Ordinary users cannot join computers'] = { (Get-ADObject (Get-ADDomain).DistinguishedName -Properties 'ms-DS-MachineAccountQuota').'ms-DS-MachineAccountQuota' -eq 0 }
    $checks.Security['AD recycle bin is on'] = { @((Get-ADOptionalFeature -Filter "Name -eq 'Recycle Bin Feature'").EnabledScopes).Count -gt 0 }
    $checks.Security['Security GPO is linked to the domain'] = { [bool]((Get-GPInheritance -Target (Get-ADDomain).DistinguishedName).GpoLinks | Where-Object { $_.DisplayName -eq $cfg.Security.GpoName -and $_.Enabled }) }
}

$results = foreach ($s in $checks.Keys) {
    if ($s -notin $Section) { continue }
    foreach ($name in $checks[$s].Keys) {
        $note = ''
        try { $ok = [bool](& $checks[$s][$name]) } catch { $ok = $false; $note = $_.Exception.Message }
        [pscustomobject]@{ Section = $s; Check = $name; Result = $(if ($ok) { 'Pass' } else { 'Fail' }); Note = $note }
    }
}
$results
$failed = @($results | Where-Object Result -eq 'Fail').Count
$passed = @($results).Count - $failed

# --- HTML report
$esc = { param($t) [Net.WebUtility]::HtmlEncode([string]$t) }
$blocks = foreach ($g in $results | Group-Object Section) {
    $rows = foreach ($r in $g.Group) { "<li class='$($r.Result.ToLower())'><b>$($r.Result)</b><span>$(& $esc $r.Check)$(if ($r.Note) { "<small>$(& $esc $r.Note)</small>" })</span></li>" }
    "<section><h2>$($g.Name)</h2><ul>$($rows -join '')</ul></section>"
}
$verdict = if ($failed) { "$failed check(s) to fix" } else { 'Every check passes' }
$html = @"
<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>Lab report</title><style>
:root{color-scheme:light dark;--bg:#f3f6fb;--card:#fff;--ink:#14202f;--dim:#5a6b80;--line:#dce3ed;--ok:#0b7a43;--ko:#b3261e}
@media(prefers-color-scheme:dark){:root{--bg:#0c1420;--card:#131e2d;--ink:#e8eef7;--dim:#93a4ba;--line:#22314a;--ok:#4cc98a;--ko:#ff8a80}}
body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.5 'Segoe UI',system-ui,sans-serif}main{max-width:1080px;margin:auto;padding:36px 24px}
h1{font-size:30px;margin:0;font-weight:650}header p{color:var(--dim);margin:4px 0 26px}.n{display:block;font-size:19px;color:var(--ink)}
.g{columns:2;column-gap:18px}section{break-inside:avoid;background:var(--card);border:1px solid var(--line);border-radius:10px;padding:16px 20px;margin:0 0 18px}h2{font-size:17px;margin:0 0 8px}
ul{list-style:none;margin:0;padding:0}li{display:flex;gap:14px;padding:7px 0;border-top:1px solid var(--line)}li b{width:36px;color:var(--ok)}.fail b{color:var(--ko)}small{display:block;color:var(--dim)}@media(max-width:760px){.g{columns:1}}
</style></head><body><main><header><h1>$verdict</h1><p><span class="n">$passed of $(@($results).Count) checks passed</span>$(& $esc $env:COMPUTERNAME), $(& $esc (Get-CimInstance Win32_OperatingSystem).Caption), $((Get-Date).ToUniversalTime().ToString('yyyy-MM-dd HH:mm')) UTC</p></header><div class="g">$($blocks -join '')</div></main></body></html>
"@
$full = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($ReportPath)
[IO.File]::WriteAllText($full, $html, (New-Object Text.UTF8Encoding $false))
Write-LabStep "$passed of $(@($results).Count) checks passed. Report: $full" $(if ($failed) { 'Info' } else { 'Done' })
if ($failed) { exit 1 } else { exit 0 }
