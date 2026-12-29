<#
.SYNOPSIS
    Installs IIS and publishes the intranet over HTTPS, for one group only.
.DESCRIPTION
    Windows sign-in is required, anonymous access is off, and HTTP is redirected to HTTPS.
    The certificate is self-signed: browsers show a warning until it is trusted. Use a real one outside the lab.
#>
[CmdletBinding(SupportsShouldProcess)]
param([string]$ConfigPath = (Join-Path $PSScriptRoot '..\config\lab.psd1'))
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'Lab.Common.psm1') -Force
Assert-LabAdministrator
Assert-LabServer
$cfg = Get-LabConfig -Path $ConfigPath
$web = $cfg.Web
$group = "$($cfg.Domain.NetbiosName)\$($web.AccessGroup)"
$redirect = "$($web.SiteName)-Redirect"
if (-not $PSCmdlet.ShouldProcess($env:COMPUTERNAME, "Install IIS and publish https://$($web.HostName) for $group")) { return }

$features = 'Web-Server', 'Web-Windows-Auth', 'Web-Url-Auth', 'Web-Http-Redirect', 'Web-Scripting-Tools'
Install-WindowsFeature -Name $features | Out-Null
Import-Module WebAdministration
Write-LabStep 'IIS installed.' Done

# --- Files
New-Item -Path $web.Path, "$($web.Path)-redirect" -ItemType Directory -Force | Out-Null
Copy-Item -Path (Join-Path $PSScriptRoot '..\web\*') -Destination $web.Path -Recurse -Force
Write-LabStep "Site files copied to $($web.Path)" Done

# --- Certificate
$label = "$($web.SiteName) (lab)"
$cert = Get-ChildItem Cert:\LocalMachine\My | Where-Object { $_.FriendlyName -eq $label -and $_.NotAfter -gt (Get-Date).AddDays(30) } | Select-Object -First 1
if ($cert) { Write-LabStep 'Certificate' Same }
else {
    $cert = New-SelfSignedCertificate -DnsName $web.HostName, $env:COMPUTERNAME, 'localhost' -CertStoreLocation Cert:\LocalMachine\My `
        -FriendlyName $label -NotAfter (Get-Date).AddYears(1)
    Write-LabStep "Self-signed certificate for $($web.HostName)" Done
}

# --- Sites
if (Get-Website -Name 'Default Web Site') {
    Stop-Website -Name 'Default Web Site'
    Set-ItemProperty 'IIS:\Sites\Default Web Site' -Name serverAutoStart -Value $false
}
if (-not (Test-Path "IIS:\AppPools\$($web.SiteName)")) {
    New-WebAppPool -Name $web.SiteName | Out-Null
    Set-ItemProperty "IIS:\AppPools\$($web.SiteName)" -Name managedRuntimeVersion -Value ''   # static files only
}
if (-not (Get-Website -Name $web.SiteName)) {
    New-Website -Name $web.SiteName -PhysicalPath $web.Path -ApplicationPool $web.SiteName -Port 443 -Ssl | Out-Null
}
$binding = Get-WebBinding -Name $web.SiteName -Protocol https
if ($binding.certificateHash -ne $cert.Thumbprint) { $binding.AddSslCertificate($cert.Thumbprint, 'My') }
if (-not (Get-Website -Name $redirect)) {
    New-Website -Name $redirect -PhysicalPath "$($web.Path)-redirect" -ApplicationPool $web.SiteName -Port 80 | Out-Null
}

# --- Access rules
$at = @{ PSPath = 'IIS:\'; Location = $web.SiteName }
Set-WebConfigurationProperty @at -Filter /system.webServer/security/authentication/anonymousAuthentication -Name enabled -Value $false
Set-WebConfigurationProperty @at -Filter /system.webServer/security/authentication/windowsAuthentication -Name enabled -Value $true
$filter = '/system.webServer/security/authorization'
$rules = @(Get-WebConfiguration @at -Filter "$filter/add")
if (-not ($rules.Count -eq 1 -and $rules[0].roles -eq $group)) {
    Clear-WebConfiguration @at -Filter $filter
    Remove-WebConfigurationProperty @at -Filter $filter -Name '.' -AtElement @{ users = '*'; roles = ''; verbs = '' } -ErrorAction SilentlyContinue
    Add-WebConfiguration @at -Filter $filter -Value @{ accessType = 'Allow'; roles = $group }
}
$to = @{ PSPath = 'IIS:\'; Location = $redirect; Filter = '/system.webServer/httpRedirect' }
Set-WebConfigurationProperty @to -Name enabled -Value $true
Set-WebConfigurationProperty @to -Name destination -Value "https://$($web.HostName)"
Set-WebConfigurationProperty @to -Name httpResponseStatus -Value 'Permanent'
Start-Website -Name $web.SiteName
Start-Website -Name $redirect
Write-LabStep "https://$($web.HostName) is open to $group" Done

# --- Name in the lab DNS
$zone = $cfg.Domain.Name
if ((Test-LabDomainController) -and $web.HostName -like "*.$zone") {
    $name = $web.HostName.Substring(0, $web.HostName.Length - $zone.Length - 1)
    if (Get-DnsServerResourceRecord -ZoneName $zone -Name $name -ErrorAction SilentlyContinue) { Write-LabStep "DNS name $($web.HostName)" Same }
    else {
        Add-DnsServerResourceRecordCName -ZoneName $zone -Name $name -HostNameAlias "$env:COMPUTERNAME.$zone"
        Write-LabStep "DNS name $($web.HostName)" Done
    }
}
