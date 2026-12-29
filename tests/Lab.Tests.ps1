# Unit tests (Pester 5). Active Directory commands are replaced by mocks, but the real modules are loaded,
# so a wrong parameter name makes the test fail.
BeforeDiscovery {
    $files = Get-ChildItem (Join-Path $PSScriptRoot '..\scripts') -Include *.ps1, *.psm1 -Recurse | ForEach-Object { @{ Name = $_.Name; Path = $_.FullName } }
}
BeforeAll {
    $root = Split-Path $PSScriptRoot
    $scripts = Join-Path $root 'scripts'
    Import-Module (Join-Path $scripts 'Lab.Common.psm1') -Force
    $cfg = Get-LabConfig (Join-Path $root 'config\lab.psd1')
    $users = Import-Csv (Join-Path $root 'config\users.csv')
}

Describe 'Files' {
    It '<Name> has no syntax error and is plain ASCII' -ForEach $files {
        $errors = $null
        [void][Management.Automation.Language.Parser]::ParseFile($Path, [ref]$null, [ref]$errors)
        $errors | Should -BeNullOrEmpty
        [IO.File]::ReadAllText($Path) | Should -Not -Match '[^\x00-\x7F]'
    }
}

Describe 'Configuration' {
    It 'every group that is used is declared' {
        $roles = $cfg.Directory.RoleGroups.Name
        $resources = $cfg.Directory.ResourceGroups.Name
        $cfg.Directory.ResourceGroups.Members | Should -BeIn $roles
        $users.RoleGroup | Should -BeIn $roles
        $cfg.Directory.HelpdeskGroup | Should -BeIn $roles
        $cfg.Share.WriteGroup, $cfg.Share.ReadGroup, $cfg.Web.AccessGroup | Should -BeIn $resources
    }
    It 'names fit the Active Directory limits' {
        $users.SamAccountName | ForEach-Object { $_.Length | Should -BeLessOrEqual 20 }
        ($users.SamAccountName | Sort-Object -Unique).Count | Should -Be @($users).Count
        $cfg.Domain.NetbiosName.Length | Should -BeLessOrEqual 15
        $cfg.Server.ComputerName.Length | Should -BeLessOrEqual 15
    }
}

Describe 'New-LabPassword' {
    It 'is long, complex and different each time' {
        $all = 1..200 | ForEach-Object { New-LabPassword }
        ($all | Sort-Object -Unique).Count | Should -Be 200
        foreach ($p in $all) {
            $p.Length | Should -BeGreaterOrEqual $cfg.Security.MinPasswordLength
            $p | Should -MatchExactly '[A-Z]'
            $p | Should -MatchExactly '[a-z]'
            $p | Should -Match '\d'
            $p | Should -Match '[^A-Za-z0-9]'
        }
    }
}

Describe '02-New-DirectoryStructure' -Tag AD {
    BeforeAll {
        Import-Module ActiveDirectory -WarningAction SilentlyContinue
        $script = Join-Path $scripts '02-New-DirectoryStructure.ps1'
        $ouCount = $cfg.Directory.ChildOUs.Count + 1
        $groupCount = $cfg.Directory.RoleGroups.Count + $cfg.Directory.ResourceGroups.Count
    }
    BeforeEach {
        Mock Assert-LabAdministrator {}
        Mock Assert-LabDomainController {}
        Mock Write-LabStep {}
        Mock New-ADOrganizationalUnit {}
        Mock New-ADGroup {}
        Mock New-ADUser {}
        Mock Add-ADGroupMember {}
    }
    It 'creates everything in an empty domain' {
        Mock Get-ADObject {}
        $out = @(& $script)
        Should -Invoke New-ADOrganizationalUnit -Exactly $ouCount
        Should -Invoke New-ADGroup -Exactly $groupCount
        Should -Invoke New-ADUser -Exactly @($users).Count -ParameterFilter { $ChangePasswordAtLogon -and $AccountPassword -is [securestring] }
        $out.Count | Should -Be @($users).Count
        ($out.FirstPassword | Sort-Object -Unique).Count | Should -Be @($users).Count
    }
    It 'creates nothing twice' {
        Mock Get-ADObject { [pscustomobject]@{ Name = 'exists' } }
        & $script | Should -BeNullOrEmpty
        Should -Invoke New-ADOrganizationalUnit -Exactly 0
        Should -Invoke New-ADGroup -Exactly 0
        Should -Invoke New-ADUser -Exactly 0
    }
    It 'changes nothing with -WhatIf' {
        Mock Get-ADObject {}
        & $script -WhatIf | Should -BeNullOrEmpty
        Should -Invoke New-ADOrganizationalUnit -Exactly 0
        Should -Invoke New-ADUser -Exactly 0
        Should -Invoke Add-ADGroupMember -Exactly 0
    }
}

Describe '05-Set-SecurityBaseline, domain part' -Tag AD {
    BeforeAll {
        Import-Module ActiveDirectory, GroupPolicy -WarningAction SilentlyContinue
        $script = Join-Path $scripts '05-Set-SecurityBaseline.ps1'
    }
    BeforeEach {
        Mock Assert-LabAdministrator {}
        Mock Assert-LabDomainController {}
        Mock Write-LabStep {}
        Mock Set-ADDefaultDomainPasswordPolicy {}
        Mock Set-ADDomain {}
        Mock Get-ADOptionalFeature {}
        Mock Enable-ADOptionalFeature {}
        Mock Get-GPO {}
        Mock New-GPO {}
        Mock New-GPLink {}
        Mock Set-GPRegistryValue {}
        Mock dsacls { $global:LASTEXITCODE = 0 }
        Mock auditpol { throw 'The domain part must not touch the server settings.' }
    }
    It 'applies the policy, the GPO and the helpdesk right' {
        & $script -Scope Domain
        Should -Invoke Set-ADDefaultDomainPasswordPolicy -Exactly 1 -ParameterFilter { $MinPasswordLength -eq 14 -and $LockoutThreshold -eq 5 }
        Should -Invoke New-GPLink -Exactly 1
        Should -Invoke Set-GPRegistryValue -Exactly $cfg.Security.GpoValues.Count
        Should -Invoke dsacls -Exactly 3
    }
    It 'stops when the helpdesk right cannot be given' {
        Mock dsacls { $global:LASTEXITCODE = 5 }
        { & $script -Scope Domain } | Should -Throw '*dsacls failed*'
    }
}
