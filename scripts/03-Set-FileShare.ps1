<#
.SYNOPSIS
    Creates the project folder and shares it, with access given to groups only.
.DESCRIPTION
    Inherited permissions are removed: on a new folder of C:\, every local user can read and create files.
    The share is encrypted and hides the folders that a person cannot open.
#>
[CmdletBinding(SupportsShouldProcess)]
param([string]$ConfigPath = (Join-Path $PSScriptRoot '..\config\lab.psd1'))
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'Lab.Common.psm1') -Force
Assert-LabAdministrator
$cfg = Get-LabConfig -Path $ConfigPath
$share = $cfg.Share

if (-not (Test-Path -LiteralPath $share.Path)) {
    if ($PSCmdlet.ShouldProcess($share.Path, 'Create folder')) {
        New-Item -Path $share.Path -ItemType Directory | Out-Null
        Write-LabStep "Folder $($share.Path)" Done
    }
}
else { Write-LabStep "Folder $($share.Path)" Same }

if ($PSCmdlet.ShouldProcess($share.Path, 'Replace NTFS permissions')) {
    $rules = @(
        @{ Who = (New-Object Security.Principal.SecurityIdentifier 'S-1-5-18');     Right = 'FullControl' }      # SYSTEM
        @{ Who = (New-Object Security.Principal.SecurityIdentifier 'S-1-5-32-544'); Right = 'FullControl' }      # Administrators
        @{ Who = (New-Object Security.Principal.NTAccount $cfg.Domain.NetbiosName, $share.WriteGroup); Right = 'Modify' }
        @{ Who = (New-Object Security.Principal.NTAccount $cfg.Domain.NetbiosName, $share.ReadGroup);  Right = 'ReadAndExecute' }
    )
    $acl = New-Object Security.AccessControl.DirectorySecurity
    $acl.SetAccessRuleProtection($true, $false)
    foreach ($r in $rules) {
        $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule $r.Who, $r.Right, 'ContainerInherit,ObjectInherit', 'None', 'Allow'))
    }
    Set-Acl -LiteralPath $share.Path -AclObject $acl
    Write-LabStep "Permissions: $($share.WriteGroup) = Modify, $($share.ReadGroup) = Read" Done
}

if (Get-SmbShare -Name $share.Name -ErrorAction SilentlyContinue) { Write-LabStep "Share \\$env:COMPUTERNAME\$($share.Name)" Same }
elseif ($PSCmdlet.ShouldProcess($share.Name, 'Create SMB share')) {
    # The share lets signed-in users through; the NTFS permissions above decide.
    New-SmbShare -Name $share.Name -Path $share.Path -FolderEnumerationMode AccessBased -EncryptData $true -CachingMode None `
        -FullAccess (Resolve-LabAccount 'S-1-5-32-544') -ChangeAccess (Resolve-LabAccount 'S-1-5-11') | Out-Null
    Write-LabStep "Share \\$env:COMPUTERNAME\$($share.Name)" Done
}
