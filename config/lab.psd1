# Single source of settings for every script. Change values here, not in the scripts.
@{
    Domain = @{
        Name        = 'lab.local'
        NetbiosName = 'LAB'
    }

    Server = @{
        ComputerName   = 'SRV-DC01'
        InterfaceAlias = 'Ethernet'          # used only with -ConfigureNetwork
        IPAddress      = '192.168.11.10'
        PrefixLength   = 24
        Gateway        = '192.168.11.1'
    }

    Directory = @{
        RootOU   = 'ProjetPro'
        ChildOUs = @('Users', 'Groups', 'Computers')

        # Who people are: global groups, filled with users.
        RoleGroups = @(
            @{ Name = 'GG_ProjetTeam'; Description = 'Project members' }
            @{ Name = 'GG_Managers';   Description = 'Project managers' }
            @{ Name = 'GG_Helpdesk';   Description = 'First-level support, may reset user passwords' }
        )

        # What can be opened: domain local groups, filled with role groups.
        ResourceGroups = @(
            @{ Name = 'DL_ProjetPartage_RW'; Description = 'Modify access to the project share'; Members = @('GG_ProjetTeam') }
            @{ Name = 'DL_ProjetPartage_R';  Description = 'Read access to the project share';   Members = @('GG_Managers') }
            @{ Name = 'DL_Intranet_Access';  Description = 'May open the intranet site';         Members = @('GG_ProjetTeam', 'GG_Managers', 'GG_Helpdesk') }
        )
        HelpdeskGroup = 'GG_Helpdesk'
    }

    Share = @{
        Name       = 'ProjetPartage'
        Path       = 'C:\ProjetPartage'
        WriteGroup = 'DL_ProjetPartage_RW'
        ReadGroup  = 'DL_ProjetPartage_R'
    }

    Web = @{
        SiteName    = 'ProjetPro-Intranet'
        HostName    = 'intranet.lab.local'
        Path        = 'C:\inetpub\projetpro-intranet'
        AccessGroup = 'DL_Intranet_Access'
    }

    Security = @{
        MinPasswordLength = 14
        PasswordHistory   = 24
        LockoutThreshold  = 5
        LockoutMinutes    = 15
        GpoName           = 'LAB - Security Baseline'

        # Each line: registry key, value name, value, why.
        GpoValues = @(
            @{ Key = 'HKLM\Software\Policies\Microsoft\Windows NT\DNSClient'; Name = 'EnableMulticast'; Value = 0; Why = 'Turn off LLMNR, used to steal password hashes' }
            @{ Key = 'HKLM\System\CurrentControlSet\Control\Lsa'; Name = 'LmCompatibilityLevel'; Value = 5; Why = 'Accept NTLMv2 only' }
            @{ Key = 'HKLM\System\CurrentControlSet\Control\SecurityProviders\WDigest'; Name = 'UseLogonCredential'; Value = 0; Why = 'Keep clear-text passwords out of memory' }
            @{ Key = 'HKLM\System\CurrentControlSet\Services\LanmanServer\Parameters'; Name = 'RequireSecuritySignature'; Value = 1; Why = 'Sign SMB traffic (server side)' }
            @{ Key = 'HKLM\System\CurrentControlSet\Services\LanmanWorkstation\Parameters'; Name = 'RequireSecuritySignature'; Value = 1; Why = 'Sign SMB traffic (client side)' }
            @{ Key = 'HKLM\Software\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging'; Name = 'EnableScriptBlockLogging'; Value = 1; Why = 'Record the PowerShell code that runs' }
            @{ Key = 'HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\System\Audit'; Name = 'ProcessCreationIncludeCmdLine_Enabled'; Value = 1; Why = 'Record command lines in event 4688' }
            @{ Key = 'HKLM\System\CurrentControlSet\Control\Lsa'; Name = 'SCENoApplyLegacyAuditPolicy'; Value = 1; Why = 'Use the detailed audit settings' }
            @{ Key = 'HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\System'; Name = 'InactivityTimeoutSecs'; Value = 900; Why = 'Lock the session after 15 minutes' }
        )

        # Subcategories are named by GUID because their names change with the Windows language.
        AuditSubcategories = @(
            @{ Name = 'Logon';                       Guid = '{0CCE9215-69AE-11D9-BED3-505054503030}' }
            @{ Name = 'Account Lockout';             Guid = '{0CCE9217-69AE-11D9-BED3-505054503030}' }
            @{ Name = 'Special Logon';               Guid = '{0CCE921B-69AE-11D9-BED3-505054503030}' }
            @{ Name = 'Process Creation';            Guid = '{0CCE922B-69AE-11D9-BED3-505054503030}' }
            @{ Name = 'User Account Management';     Guid = '{0CCE9235-69AE-11D9-BED3-505054503030}' }
            @{ Name = 'Security Group Management';   Guid = '{0CCE9237-69AE-11D9-BED3-505054503030}' }
            @{ Name = 'Credential Validation';       Guid = '{0CCE923F-69AE-11D9-BED3-505054503030}' }
            @{ Name = 'Kerberos Authentication';     Guid = '{0CCE9242-69AE-11D9-BED3-505054503030}' }
        )
    }
}
