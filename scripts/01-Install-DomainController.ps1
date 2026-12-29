<#
.SYNOPSIS
    Turns a new Windows Server into the first domain controller of the lab.
.DESCRIPTION
    Run it, let the server restart, and run it again until it says the server is a domain controller.
    The recovery (DSRM) password is asked for on screen and never stored.
.EXAMPLE
    .\01-Install-DomainController.ps1 -ConfigureNetwork
#>
[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
param(
    [string]$ConfigPath = (Join-Path $PSScriptRoot '..\config\lab.psd1'),
    # Also sets the static address of the configuration file. Do not use it over a remote session.
    [switch]$ConfigureNetwork
)
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'Lab.Common.psm1') -Force
Assert-LabAdministrator
Assert-LabServer
$cfg = Get-LabConfig -Path $ConfigPath

if (Test-LabDomainController) {
    Write-LabStep "This server is already a domain controller." Same
    return
}

if ($ConfigureNetwork) {
    $net = $cfg.Server
    $current = Get-NetIPAddress -InterfaceAlias $net.InterfaceAlias -AddressFamily IPv4 -ErrorAction SilentlyContinue
    if ($current.IPAddress -contains $net.IPAddress) {
        Write-LabStep "Static address $($net.IPAddress) is already set." Same
    }
    elseif ($PSCmdlet.ShouldProcess($net.InterfaceAlias, "Set static address $($net.IPAddress)")) {
        Set-NetIPInterface -InterfaceAlias $net.InterfaceAlias -AddressFamily IPv4 -Dhcp Disabled
        $current | Remove-NetIPAddress -Confirm:$false -ErrorAction SilentlyContinue   # may be gone with DHCP
        Get-NetRoute -InterfaceAlias $net.InterfaceAlias -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | Remove-NetRoute -Confirm:$false
        New-NetIPAddress -InterfaceAlias $net.InterfaceAlias -IPAddress $net.IPAddress -PrefixLength $net.PrefixLength -DefaultGateway $net.Gateway | Out-Null
        Set-DnsClientServerAddress -InterfaceAlias $net.InterfaceAlias -ServerAddresses '127.0.0.1'
        Write-LabStep "Static address set to $($net.IPAddress)." Done
    }
}

if ($env:COMPUTERNAME -ne $cfg.Server.ComputerName) {
    if ($PSCmdlet.ShouldProcess($env:COMPUTERNAME, "Rename to $($cfg.Server.ComputerName) and restart")) {
        Rename-Computer -NewName $cfg.Server.ComputerName -Force
        Write-LabStep 'The server restarts now. Run this script again afterwards.' Done
        Restart-Computer -Force
    }
    return
}

if ($PSCmdlet.ShouldProcess($env:COMPUTERNAME, "Install AD DS and create the forest $($cfg.Domain.Name)")) {
    Install-WindowsFeature -Name AD-Domain-Services, DNS, GPMC -IncludeManagementTools | Out-Null
    Write-LabStep 'Roles installed. Choose the recovery (DSRM) password.' Done
    $recovery = Read-Host -Prompt 'DSRM password' -AsSecureString
    Install-ADDSForest -DomainName $cfg.Domain.Name -DomainNetbiosName $cfg.Domain.NetbiosName `
        -InstallDns -SafeModeAdministratorPassword $recovery -Force
}
