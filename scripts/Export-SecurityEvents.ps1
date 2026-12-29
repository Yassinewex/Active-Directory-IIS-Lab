<#
.SYNOPSIS
    Saves the important Windows security events to a JSON file.
.DESCRIPTION
    The file can be imported in the SOC platform (https://github.com/Yassinewex/SOC):
    Journaux > Importer > Windows Security.
.EXAMPLE
    .\Export-SecurityEvents.ps1 -Hours 24 -Path .\events.json
#>
[CmdletBinding()]
param(
    [ValidateRange(1, 720)][int]$Hours = 24,
    [string]$Path = '.\windows_security.json',
    [ValidateRange(1, 50000)][int]$MaxEvents = 5000
)
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'Lab.Common.psm1') -Force
Assert-LabAdministrator

# Failed and successful sign-ins, account and group changes, lockouts, log erased
$ids = 4624, 4625, 4720, 4728, 4732, 4740, 1102
$found = @(Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = $ids; StartTime = (Get-Date).AddHours(-$Hours) } -MaxEvents $MaxEvents -ErrorAction SilentlyContinue)
$events = foreach ($e in $found) {
    $data = @{}
    foreach ($d in @(([xml]$e.ToXml()).SelectNodes("//*[local-name()='Data' and @Name]"))) { $data[$d.Name] = $d.InnerText }
    if ($e.Id -eq 4624 -and $data['LogonType'] -notin '2', '3', '10') { continue }     # services and scheduled tasks
    if ("$($data['TargetUserName'])" -match '\$$|^(SYSTEM|ANONYMOUS LOGON|DWM-\d+|UMFD-\d+)$') { continue }
    [ordered]@{
        EventID        = $e.Id
        TimeCreated    = $e.TimeCreated.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
        Computer       = $e.MachineName
        TargetUserName = $data['TargetUserName']
        IpAddress      = $data['IpAddress']
        LogonType      = $data['LogonType']
    }
}
$events = @($events)
$full = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path)
$json = if ($events.Count) { ConvertTo-Json -InputObject $events -Depth 3 } else { '[]' }
[IO.File]::WriteAllText($full, $json, (New-Object Text.UTF8Encoding $false))
Write-LabStep "$($events.Count) events saved to $full" Done
