param(
  [Parameter(Mandatory = $true)]
  [string]$ConfigPath
)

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

function Test-IPv4Cidr {
  param([string]$Value)
  if ($Value -match '^(?:\d{1,3}\.){3}\d{1,3}/(?:[0-9]|[1-2][0-9]|3[0-2])$') {
    $parts = $Value.Split('/')
    $octets = $parts[0].Split('.')
    foreach ($o in $octets) {
      if ([int]$o -lt 0 -or [int]$o -gt 255) { return $false }
    }
    return $true
  }
  return $false
}

function Get-PrefixLengthFromSubnetMask {
  param([string]$MaskDotted)
  $parts = $MaskDotted.Split('.')
  if ($parts.Count -ne 4) { return -1 }
  $prefix = 0
  $inZeros = $false
  foreach ($p in $parts) {
    $byte = [int]$p
    if ($byte -lt 0 -or $byte -gt 255) { return -1 }
    for ($i = 7; $i -ge 0; $i--) {
      $bit = ($byte -shr $i) -band 1
      if ($bit -eq 1) {
        if ($inZeros) { return -1 }
        $prefix++
      } else {
        $inZeros = $true
      }
    }
  }
  return $prefix
}

function Convert-IPv4MaskNotationToCidr {
  param([string]$Value, [string]$ContextName)
  if ($Value -notmatch '^((?:\d{1,3}\.){3}\d{1,3})/((?:\d{1,3}\.){3}\d{1,3})$') {
    Stop-WithError "${ContextName}: remoteAddresses contains invalid IPv4/mask '$Value'."
  }
  $network = $Matches[1]
  $mask = $Matches[2]
  foreach ($o in $network.Split('.')) {
    $n = [int]$o
    if ($n -lt 0 -or $n -gt 255) { Stop-WithError "${ContextName}: remoteAddresses contains invalid network '$network'." }
  }
  $prefix = Get-PrefixLengthFromSubnetMask -MaskDotted $mask
  if ($prefix -lt 0) {
    Stop-WithError "${ContextName}: remoteAddresses contains non-contiguous subnet mask '$mask'."
  }
  return "${network}/${prefix}"
}

function Test-IsTcpFirewallProtocol {
  param([object]$Protocol)
  $s = [string]$Protocol
  if ($s -eq '6') { return $true }
  if ([string]::IsNullOrWhiteSpace($s)) { return $false }
  return ($s.Trim().ToUpper() -eq 'TCP')
}

function Normalize-RemoteAddresses {
  param([object[]]$Addresses, [string]$ContextName)
  if ($null -eq $Addresses -or $Addresses.Count -eq 0) {
    Stop-WithError "${ContextName}: remoteAddresses must be a non-empty array."
  }
  $normalized = @()
  foreach ($addr in $Addresses) {
    if ($null -eq $addr) { Stop-WithError "${ContextName}: remoteAddresses contains null." }
    $trimmed = ([string]$addr).Trim()
    if ($trimmed -match '^(?i:any|localsubnet)$') {
      Stop-WithError "${ContextName}: remoteAddresses contains unsupported value '$trimmed'."
    }
    if ($trimmed.Contains(':')) {
      Stop-WithError "${ContextName}: remoteAddresses contains IPv6 '$trimmed'."
    }
    if (Test-IPv4Cidr -Value $trimmed) {
      $normalized += $trimmed
    } elseif ($trimmed -match '/(?:\d{1,3}\.){3}\d{1,3}$') {
      $normalized += (Convert-IPv4MaskNotationToCidr -Value $trimmed -ContextName $ContextName)
    } else {
      Stop-WithError "${ContextName}: remoteAddresses contains non-IPv4-CIDR '$trimmed'."
    }
  }
  return @($normalized | Sort-Object -Unique)
}

function Normalize-Profile {
  param([string]$Profile, [string]$ContextName)
  if ([string]::IsNullOrWhiteSpace($Profile)) {
    Stop-WithError "${ContextName}: profile must be set."
  }
  $p = $Profile.Trim().ToLower()
  switch ($p) {
    'domain' { return 'Domain' }
    'private' { return 'Private' }
    'public' { return 'Public' }
    default { Stop-WithError "${ContextName}: unsupported profile '$Profile'." }
  }
}

function Normalize-RuleFromJson {
  param([object]$Rule, [int]$Index)
  $required = @('name', 'direction', 'action', 'protocol', 'localPort', 'remoteAddresses', 'profile')
  foreach ($key in $required) {
    if (-not ($Rule.PSObject.Properties.Name -contains $key)) {
      Stop-WithError "rules[$Index]: missing required key '$key'."
    }
  }

  $name = [string]$Rule.name
  if ([string]::IsNullOrWhiteSpace($name) -or -not $name.StartsWith('WHI-')) {
    Stop-WithError "rules[$Index]: name must be non-empty and start with 'WHI-'."
  }
  if ((([string]$Rule.direction).Trim().ToLower()) -ne 'inbound') {
    Stop-WithError "rules[$Index]: direction must be 'Inbound'."
  }
  if ((([string]$Rule.action).Trim().ToLower()) -ne 'allow') {
    Stop-WithError "rules[$Index]: action must be 'Allow'."
  }
  if ((([string]$Rule.protocol).Trim().ToUpper()) -ne 'TCP') {
    Stop-WithError "rules[$Index]: protocol must be 'TCP'."
  }

  $parsedPort = 0
  if (-not [int]::TryParse([string]$Rule.localPort, [ref]$parsedPort) -or $parsedPort -le 0 -or $parsedPort -gt 65535) {
    Stop-WithError "rules[$Index]: localPort must be a single integer between 1 and 65535."
  }

  $profile = Normalize-Profile -Profile ([string]$Rule.profile) -ContextName "rules[$Index]"
  $remote = Normalize-RemoteAddresses -Addresses @($Rule.remoteAddresses) -ContextName "rules[$Index]"

  return [PSCustomObject]@{
    name            = $name.Trim()
    direction       = 'Inbound'
    action          = 'Allow'
    protocol        = 'TCP'
    localPort       = $parsedPort
    remoteAddresses = $remote
    profile         = $profile
  }
}

function Get-DesiredRules {
  param([string]$Path)
  if (-not (Test-Path -LiteralPath $Path)) {
    Stop-WithError "Config file not found: $Path"
  }
  $json = Get-Content -LiteralPath $Path -Raw | ConvertFrom-Json
  if (-not ($json.PSObject.Properties.Name -contains 'rules') -or $null -eq $json.rules) {
    Stop-WithError "Config must contain top-level 'rules' array."
  }
  $out = @()
  $i = 0
  foreach ($r in @($json.rules)) {
    $out += Normalize-RuleFromJson -Rule $r -Index $i
    $i++
  }
  $dups = $out | Group-Object -Property name | Where-Object { $_.Count -gt 1 }
  if ($dups.Count -gt 0) {
    Stop-WithError "Config contains duplicate rule name(s): $($dups.Name -join ', ')"
  }
  return $out
}

function Get-CurrentRules {
  $ruleObjs = Get-NetFirewallRule -Direction Inbound | Where-Object { $_.DisplayName -like 'WHI-*' }
  $dups = $ruleObjs | Group-Object -Property DisplayName | Where-Object { $_.Count -gt 1 }
  if ($dups.Count -gt 0) {
    Stop-WithError "Current state has duplicate managed rule name(s): $($dups.Name -join ', ')"
  }

  $out = @()
  foreach ($r in $ruleObjs) {
    $pf = Get-NetFirewallPortFilter -AssociatedNetFirewallRule $r
    $af = Get-NetFirewallAddressFilter -AssociatedNetFirewallRule $r
    if (@($pf).Count -ne 1 -or @($af).Count -ne 1) {
      Stop-WithError "Current rule '$($r.DisplayName)' has unexpected filter count."
    }

    if ($pf.LocalPort -match ',' -or $pf.LocalPort -match '-' -or $pf.LocalPort -match '^(?i:any)$') {
      Stop-WithError "Current rule '$($r.DisplayName)' has unsupported localPort '$($pf.LocalPort)'."
    }
    $port = 0
    if (-not [int]::TryParse([string]$pf.LocalPort, [ref]$port)) {
      Stop-WithError "Current rule '$($r.DisplayName)' has non-integer localPort '$($pf.LocalPort)'."
    }

    $profileValue = [string]$r.Profile
    if ($profileValue -match ',') {
      Stop-WithError "Current rule '$($r.DisplayName)' has multiple profile values '$profileValue'."
    }
    $profile = Normalize-Profile -Profile $profileValue -ContextName "Current rule '$($r.DisplayName)'"
    $remote = Normalize-RemoteAddresses -Addresses @($af.RemoteAddress -split ',') -ContextName "Current rule '$($r.DisplayName)'"

    if (-not (Test-IsTcpFirewallProtocol -Protocol $pf.Protocol)) {
      Stop-WithError "Current rule '$($r.DisplayName)' has unsupported protocol '$($pf.Protocol)' (only TCP)."
    }
    if ([string]$r.Action -ne 'Allow') {
      Stop-WithError "Current rule '$($r.DisplayName)' has unsupported action '$($r.Action)' (only Allow)."
    }

    $out += [PSCustomObject]@{
      name            = [string]$r.DisplayName
      direction       = 'Inbound'
      action          = 'Allow'
      protocol        = 'TCP'
      localPort       = $port
      remoteAddresses = $remote
      profile         = $profile
    }
  }
  return $out
}

function Test-RuleEquivalent {
  param([object]$A, [object]$B)
  if ($A.direction -ne $B.direction) { return $false }
  if ($A.action -ne $B.action) { return $false }
  if ($A.protocol -ne $B.protocol) { return $false }
  if ([int]$A.localPort -ne [int]$B.localPort) { return $false }
  if ($A.profile -ne $B.profile) { return $false }
  return (($A.remoteAddresses -join ',') -eq ($B.remoteAddresses -join ','))
}

function Get-Diff {
  param([object[]]$Desired, [object[]]$Current)
  $desiredMap = @{}
  foreach ($d in $Desired) { $desiredMap[$d.name] = $d }
  $currentMap = @{}
  foreach ($c in $Current) { $currentMap[$c.name] = $c }
  $allNames = @($desiredMap.Keys + $currentMap.Keys | Sort-Object -Unique)
  $ops = @()
  foreach ($name in $allNames) {
    $hasDesired = $desiredMap.ContainsKey($name)
    $hasCurrent = $currentMap.ContainsKey($name)
    if ($hasDesired -and -not $hasCurrent) {
      $ops += [PSCustomObject]@{ operation = 'CREATE'; name = $name; desired = $desiredMap[$name]; current = $null }
    } elseif (-not $hasDesired -and $hasCurrent) {
      $ops += [PSCustomObject]@{ operation = 'DELETE'; name = $name; desired = $null; current = $currentMap[$name] }
    } else {
      if (Test-RuleEquivalent -A $desiredMap[$name] -B $currentMap[$name]) {
        $ops += [PSCustomObject]@{ operation = 'NO CHANGES'; name = $name; desired = $desiredMap[$name]; current = $currentMap[$name] }
      } else {
        $ops += [PSCustomObject]@{ operation = 'UPDATE'; name = $name; desired = $desiredMap[$name]; current = $currentMap[$name] }
      }
    }
  }
  return $ops
}

function Apply-CreateRule {
  param([object]$Rule)
  New-NetFirewallRule `
    -DisplayName $Rule.name `
    -Direction Inbound `
    -Action Allow `
    -Protocol TCP `
    -LocalPort $Rule.localPort `
    -RemoteAddress ($Rule.remoteAddresses -join ',') `
    -Profile $Rule.profile | Out-Null
}

function Apply-UpdateRule {
  param([object]$Rule)
  try {
    Set-NetFirewallRule -DisplayName $Rule.name -Direction Inbound -Action Allow -Profile $Rule.profile | Out-Null
    Set-NetFirewallRule -DisplayName $Rule.name -Direction Inbound -RemoteAddress ($Rule.remoteAddresses -join ',') | Out-Null
    Set-NetFirewallRule -DisplayName $Rule.name -Direction Inbound -Protocol TCP -LocalPort $Rule.localPort | Out-Null
  } catch {
    Remove-NetFirewallRule -DisplayName $Rule.name -Direction Inbound | Out-Null
    Apply-CreateRule -Rule $Rule
  }
}

Assert-NetSecurityModule
Assert-Administrator

$desiredRules = Get-DesiredRules -Path $ConfigPath
$currentRules = Get-CurrentRules
$diff = Get-Diff -Desired $desiredRules -Current $currentRules
$changes = $diff | Where-Object { $_.operation -ne 'NO CHANGES' }

if ($changes.Count -eq 0) {
  Write-Output "NO CHANGES"
  exit 0
}

foreach ($d in $diff) {
  switch ($d.operation) {
    'CREATE' {
      Apply-CreateRule -Rule $d.desired
      Write-Output "[CREATE] $($d.name)"
    }
    'UPDATE' {
      Apply-UpdateRule -Rule $d.desired
      Write-Output "[UPDATE] $($d.name)"
    }
    'DELETE' {
      Remove-NetFirewallRule -DisplayName $d.name -Direction Inbound | Out-Null
      Write-Output "[DELETE] $($d.name)"
    }
    default {
      Write-Output "[NO CHANGES] $($d.name)"
    }
  }
}
