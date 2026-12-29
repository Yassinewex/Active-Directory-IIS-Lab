<#
.SYNOPSIS
    Creates the organizational units, groups and users of the lab.
.DESCRIPTION
    Users go into role groups (GG_), role groups go into resource groups (DL_), and only
    resource groups receive permissions. Objects that already exist are left untouched.
    Each new user gets a different random password, returned once, to change at first sign-in.
.EXAMPLE
    .\02-New-DirectoryStructure.ps1 -WhatIf
.EXAMPLE
    .\02-New-DirectoryStructure.ps1 | Format-Table
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [string]$ConfigPath = (Join-Path $PSScriptRoot '..\config\lab.psd1'),
    [string]$UserCsv = (Join-Path $PSScriptRoot '..\config\users.csv')
)
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'Lab.Common.psm1') -Force
Assert-LabAdministrator
Assert-LabDomainController
$cfg = Get-LabConfig -Path $ConfigPath
$dir = $cfg.Directory
$domainDN = ConvertTo-LabDomainDN $cfg.Domain.Name
$rootDN = "OU=$($dir.RootOU),$domainDN"

# --- Organizational units
$units = @(@{ Name = $dir.RootOU; Parent = $domainDN }) + @($dir.ChildOUs | ForEach-Object { @{ Name = $_; Parent = $rootDN } })
foreach ($u in $units) {
    $dn = "OU=$($u.Name),$($u.Parent)"
    if (Get-ADObject -LDAPFilter "(distinguishedName=$dn)") { Write-LabStep "OU $dn" Same }
    elseif ($PSCmdlet.ShouldProcess($dn, 'Create organizational unit')) {
        New-ADOrganizationalUnit -Name $u.Name -Path $u.Parent -ProtectedFromAccidentalDeletion $true
        Write-LabStep "OU $dn" Done
    }
}

# --- Groups
$groups = @($dir.RoleGroups | ForEach-Object { @{ Name = $_.Name; Description = $_.Description; Scope = 'Global' } }) +
          @($dir.ResourceGroups | ForEach-Object { @{ Name = $_.Name; Description = $_.Description; Scope = 'DomainLocal' } })
foreach ($g in $groups) {
    if (Get-ADObject -LDAPFilter "(sAMAccountName=$($g.Name))") { Write-LabStep "Group $($g.Name)" Same }
    elseif ($PSCmdlet.ShouldProcess($g.Name, "Create $($g.Scope) group")) {
        New-ADGroup -Name $g.Name -SamAccountName $g.Name -GroupScope $g.Scope -GroupCategory Security `
            -Path "OU=Groups,$rootDN" -Description $g.Description
        Write-LabStep "Group $($g.Name) ($($g.Scope))" Done
    }
}
foreach ($g in $dir.ResourceGroups) {
    if ($PSCmdlet.ShouldProcess($g.Name, "Add $($g.Members -join ', ')")) { Add-ADGroupMember -Identity $g.Name -Members $g.Members }
}

# --- Users
foreach ($p in Import-Csv -LiteralPath $UserCsv) {
    if (Get-ADObject -LDAPFilter "(sAMAccountName=$($p.SamAccountName))") { Write-LabStep "User $($p.SamAccountName)" Same; continue }
    if (-not $PSCmdlet.ShouldProcess($p.SamAccountName, "Create user in $($p.RoleGroup)")) { continue }
    $password = New-LabPassword
    $user = @{
        Name                  = "$($p.GivenName) $($p.Surname)"
        DisplayName           = "$($p.GivenName) $($p.Surname)"
        GivenName             = $p.GivenName
        Surname               = $p.Surname
        SamAccountName        = $p.SamAccountName
        UserPrincipalName     = "$($p.SamAccountName)@$($cfg.Domain.Name)"
        Department            = $p.Department
        Title                 = $p.Title
        Path                  = "OU=Users,$rootDN"
        AccountPassword       = ConvertTo-LabSecureString $password
        ChangePasswordAtLogon = $true
        Enabled               = $true
    }
    New-ADUser @user
    Add-ADGroupMember -Identity $p.RoleGroup -Members $p.SamAccountName
    Write-LabStep "User $($p.SamAccountName) in $($p.RoleGroup)" Done
    [pscustomobject]@{ User = $p.SamAccountName; Group = $p.RoleGroup; FirstPassword = $password }
}
