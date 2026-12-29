<#
.SYNOPSIS
    Applies the security settings of the lab.
.DESCRIPTION
    Domain: password and lockout policy, recycle bin, no computer joins by ordinary users, one GPO,
    and the right for the helpdesk to reset passwords of project users only.
    Server: detailed audit, SMB signing, SMBv1 off, print spooler off.
.PARAMETER Scope
    All (default), Domain or Server.
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [string]$ConfigPath = (Join-Path $PSScriptRoot '..\config\lab.psd1'),
    [ValidateSet('All', 'Domain', 'Server')][string]$Scope = 'All'
)
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'Lab.Common.psm1') -Force
Assert-LabAdministrator
$cfg = Get-LabConfig -Path $ConfigPath
$sec = $cfg.Security

if ($Scope -ne 'Server') {
    Assert-LabDomainController
    $domain = $cfg.Domain.Name
    $domainDN = ConvertTo-LabDomainDN $domain

    if ($PSCmdlet.ShouldProcess($domain, 'Set password and lockout policy')) {
        $lock = New-TimeSpan -Minutes $sec.LockoutMinutes
        Set-ADDefaultDomainPasswordPolicy -Identity $domain -ComplexityEnabled $true -MinPasswordLength $sec.MinPasswordLength `
            -PasswordHistoryCount $sec.PasswordHistory -LockoutThreshold $sec.LockoutThreshold -LockoutDuration $lock -LockoutObservationWindow $lock
        Write-LabStep "Passwords: $($sec.MinPasswordLength) characters, locked after $($sec.LockoutThreshold) failures" Done
    }
    if ($PSCmdlet.ShouldProcess($domain, 'Stop ordinary users from joining computers')) {
        Set-ADDomain -Identity $domain -Replace @{ 'ms-DS-MachineAccountQuota' = 0 }
        Write-LabStep 'Only administrators can join computers' Done
    }
    if (@((Get-ADOptionalFeature -Filter "Name -eq 'Recycle Bin Feature'").EnabledScopes).Count) { Write-LabStep 'AD recycle bin' Same }
    elseif ($PSCmdlet.ShouldProcess($domain, 'Enable the AD recycle bin (cannot be turned off)')) {
        Enable-ADOptionalFeature -Identity 'Recycle Bin Feature' -Scope ForestOrConfigurationSet -Target $domain -Confirm:$false
        Write-LabStep 'AD recycle bin' Done
    }
    if ($PSCmdlet.ShouldProcess($sec.GpoName, 'Create or update the GPO')) {
        if (-not (Get-GPO -Name $sec.GpoName -Domain $domain -ErrorAction SilentlyContinue)) {
            New-GPO -Name $sec.GpoName -Domain $domain -Comment 'Managed by 05-Set-SecurityBaseline.ps1' | Out-Null
            New-GPLink -Name $sec.GpoName -Domain $domain -Target $domainDN | Out-Null
        }
        foreach ($v in $sec.GpoValues) {
            Set-GPRegistryValue -Name $sec.GpoName -Domain $domain -Key $v.Key -ValueName $v.Name -Type DWord -Value $v.Value | Out-Null
            Write-LabStep "GPO: $($v.Why)" Done
        }
    }
    $usersOU = "OU=Users,OU=$($cfg.Directory.RootOU),$domainDN"
    $helpdesk = "$($cfg.Domain.NetbiosName)\$($cfg.Directory.HelpdeskGroup)"
    if ($PSCmdlet.ShouldProcess($usersOU, "Let $helpdesk reset passwords")) {
        foreach ($right in 'CA;Reset Password;user', 'RPWP;pwdLastSet;user', 'RPWP;lockoutTime;user') {
            dsacls $usersOU /I:S /G "${helpdesk}:$right" | Out-Null
            if ($LASTEXITCODE) { throw "dsacls failed on '$right' (code $LASTEXITCODE)." }
        }
        Write-LabStep "$helpdesk can reset passwords in $usersOU" Done
    }
}

if ($Scope -ne 'Domain') {
    if ($PSCmdlet.ShouldProcess($env:COMPUTERNAME, 'Turn on detailed audit')) {
        foreach ($a in $sec.AuditSubcategories) {
            auditpol /set /subcategory:"$($a.Guid)" /success:enable /failure:enable | Out-Null
            if ($LASTEXITCODE) { throw "auditpol failed on $($a.Name) (code $LASTEXITCODE)." }
        }
        Write-LabStep "Audit: $($sec.AuditSubcategories.Count) categories" Done
    }
    if ($PSCmdlet.ShouldProcess($env:COMPUTERNAME, 'Require SMB signing, turn off SMBv1')) {
        Set-SmbServerConfiguration -EnableSMB1Protocol $false -RequireSecuritySignature $true -Force
        Write-LabStep 'SMB: signing required, version 1 off' Done
    }
    if ($PSCmdlet.ShouldProcess($env:COMPUTERNAME, 'Turn off the print spooler')) {
        Get-Service -Name Spooler -ErrorAction SilentlyContinue | Stop-Service -Force -PassThru | Set-Service -StartupType Disabled
        Write-LabStep 'Print spooler off' Done
    }
}
