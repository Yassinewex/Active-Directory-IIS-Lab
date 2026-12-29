# Functions shared by the lab scripts.
Set-StrictMode -Version 2.0

function Get-LabConfig {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) { throw "Configuration file not found: $Path" }
    Import-PowerShellDataFile -LiteralPath $Path
}

function Assert-LabAdministrator {
    $me = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
    if (-not $me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Open PowerShell as administrator, then run this script again.'
    }
}

function Test-LabDomainController {
    (Get-CimInstance -ClassName Win32_ComputerSystem).DomainRole -ge 4
}

function Assert-LabDomainController {
    if (-not (Test-LabDomainController)) {
        throw 'This server is not a domain controller yet. Run 01-Install-DomainController.ps1 first.'
    }
}

function Assert-LabServer {
    if ((Get-CimInstance -ClassName Win32_OperatingSystem).ProductType -eq 1) {
        throw 'This script needs Windows Server.'
    }
}

function ConvertTo-LabDomainDN {
    param([Parameter(Mandatory)][string]$DomainName)
    ($DomainName.Split('.') | ForEach-Object { "DC=$_" }) -join ','
}

function New-LabPassword {
    <# Random password with at least one character of each type. Look-alike characters are left out. #>
    [CmdletBinding()]
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Returns a string, changes nothing.')]
    param([ValidateRange(8, 64)][int]$Length = 18)
    $sets = 'ABCDEFGHJKLMNPQRSTUVWXYZ', 'abcdefghijkmnpqrstuvwxyz', '23456789', '!#%+-=?@_'
    $rng = [Security.Cryptography.RandomNumberGenerator]::Create()
    try {
        $next = {
            param([int]$max)
            $b = New-Object byte[] 4
            $limit = [uint32]::MaxValue - ([uint32]::MaxValue % $max)
            do { $rng.GetBytes($b); $n = [BitConverter]::ToUInt32($b, 0) } while ($n -ge $limit)
            [int]($n % $max)
        }
        $chars = New-Object System.Collections.Generic.List[char]
        foreach ($s in $sets) { $chars.Add($s[(& $next $s.Length)]) }
        $all = -join $sets
        while ($chars.Count -lt $Length) { $chars.Add($all[(& $next $all.Length)]) }
        for ($i = $chars.Count - 1; $i -gt 0; $i--) {
            $j = & $next ($i + 1)
            $t = $chars[$i]; $chars[$i] = $chars[$j]; $chars[$j] = $t
        }
        -join $chars
    }
    finally { $rng.Dispose() }
}

function ConvertTo-LabSecureString {
    param([Parameter(Mandatory)][string]$Text)
    $s = New-Object System.Security.SecureString
    foreach ($c in $Text.ToCharArray()) { $s.AppendChar($c) }
    $s.MakeReadOnly()
    $s
}

function Resolve-LabAccount {
    <# Full account name from a SID (built-in accounts have a different name in each language). #>
    param([Parameter(Mandatory)][string]$Sid)
    (New-Object Security.Principal.SecurityIdentifier $Sid).Translate([Security.Principal.NTAccount]).Value
}

function Write-LabStep {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingWriteHost', '', Justification = 'Progress for the person at the console.')]
    param([Parameter(Mandatory)][string]$Message, [ValidateSet('Info', 'Done', 'Same')][string]$State = 'Info')
    $mark = @{ Info = '[..]'; Done = '[OK]'; Same = '[==]' }[$State]
    $color = @{ Info = 'Cyan'; Done = 'Green'; Same = 'DarkGray' }[$State]
    Write-Host "$mark $Message" -ForegroundColor $color
}

Export-ModuleMember -Function *-Lab*
