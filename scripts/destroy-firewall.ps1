$ErrorActionPreference = 'Stop'

function Stop-WithError {
  param([string]$Message)
  Write-Error $Message
  exit 1
}

function Assert-NetSecurityModule {
  if (-not (Get-Module -ListAvailable -Name NetSecurity)) {
    Stop-WithError "NetSecurity module is not available."
  }
}

function Assert-Administrator {
  $id = [Security.Principal.WindowsIdentity]::GetCurrent()
  $principal = New-Object Security.Principal.WindowsPrincipal($id)
  if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Stop-WithError "Administrator privileges are required."
  }
}

Assert-NetSecurityModule
Assert-Administrator

$targets = Get-NetFirewallRule -Direction Inbound | Where-Object { $_.DisplayName -like 'WHI-*' }

if (@($targets).Count -eq 0) {
  Write-Output "NO TARGETS"
  exit 0
}

foreach ($r in $targets) {
  Remove-NetFirewallRule -DisplayName $r.DisplayName -Direction Inbound | Out-Null
  Write-Output "[DELETE] $($r.DisplayName)"
}
