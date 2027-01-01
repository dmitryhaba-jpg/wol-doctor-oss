# WOL Doctor private v0.1 alpha. Read-only collector. No network traffic or elevation.
# Emits allowlisted JSON to stdout; the caller decides whether to save it.
# Intended for Windows PowerShell 5.1 and PowerShell 7 on Windows.
$ErrorActionPreference = 'Stop'
$WarningPreference = 'SilentlyContinue'
$ProgressPreference = 'SilentlyContinue'

function Get-PmEnum($Value) {
    if ($null -eq $Value) { return 'unknown' }
    switch ([string]$Value) {
        'Enabled' { return 'enabled' }
        'Disabled' { return 'disabled' }
        'Unsupported' { return 'unsupported' }
        '2' { return 'enabled' }
        '1' { return 'disabled' }
        '0' { return 'unsupported' }
        default { return 'unknown' }
    }
}

function Get-MediumEnum($Adapter) {
    try {
        # NDIS_PHYSICAL_MEDIUM, rather than emulated Ethernet media type.
        $medium = [string]$Adapter.NdisPhysicalMedium
        switch ($medium) {
            '14' { return 'ethernet' }
            '802.3' { return 'ethernet' }
            'NdisPhysicalMedium802_3' { return 'ethernet' }
            '1' { return 'wifi' }
            '9' { return 'wifi' }
            'Wireless LAN' { return 'wifi' }
            'Native 802.11' { return 'wifi' }
            'NdisPhysicalMediumWirelessLan' { return 'wifi' }
            'NdisPhysicalMediumNative802_11' { return 'wifi' }
            default { return 'unknown' }
        }
    } catch { return 'unknown' }
}

$snapshot = [ordered]@{
    schema_version = 1
    origin = 'windows_collector'
    adapter_query = 'unavailable'
    powercfg_sleep_query = 'unavailable'
    powercfg_armed_query = 'unavailable'
    fast_startup_registry = 'unknown'
    adapters = @()
}

if ($env:OS -ne 'Windows_NT') {
    # Never attempt queries on non-Windows systems.
    $snapshot | ConvertTo-Json -Depth 5
    return
}

try {
    $value = Get-ItemPropertyValue -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Power' -Name 'HiberbootEnabled' -ErrorAction Stop
    if ([string]$value -eq '1') { $snapshot.fast_startup_registry = 'enabled' }
    elseif ([string]$value -eq '0') { $snapshot.fast_startup_registry = 'disabled' }
} catch { }

$armed = @()
$powercfg = Join-Path $env:SystemRoot 'System32\powercfg.exe'
try {
    # Do not export the localized powercfg output (may include hardware names).
    $null = & $powercfg /a 2>$null
    if ($LASTEXITCODE -eq 0) { $snapshot.powercfg_sleep_query = 'ok' }
} catch { }
try {
    $armed = @(& $powercfg /devicequery wake_armed 2>$null)
    if ($LASTEXITCODE -eq 0) { $snapshot.powercfg_armed_query = 'ok' }
    else { $armed = @() }
} catch { $armed = @() }

$adapters = @()
try {
    $adapters = @(Get-NetAdapter -Physical -ErrorAction Stop)
    # The report schema bounds adapter count. Do not silently truncate.
    if ($adapters.Count -le 64) { $snapshot.adapter_query = 'ok' }
    else { $adapters = @() }
} catch { $adapters = @() }

$rows = @(
    foreach ($adapter in $adapters) {
        $row = [ordered]@{
            medium = Get-MediumEnum $adapter
            link = 'unknown'
            magic_power = 'unknown'
            magic_driver = 'unknown'
            wake_armed = 'unknown'
        }
        try {
            # Treat only known exact values as evidence, not guesses about localized text.
            switch ([string]$adapter.Status) {
                'Up' { $row.link = 'up' }
                'Down' { $row.link = 'down' }
                'Disconnected' { $row.link = 'down' }
                'Disabled' { $row.link = 'down' }
            }
        } catch { }

        # Query only the chosen local physical adapter, discarding name/description.
        # Power management often requires elevation; report unknown instead of requesting it.
        if (-not [string]::IsNullOrWhiteSpace([string]$adapter.Name)) {
            try {
                $safeName = [WildcardPattern]::Escape([string]$adapter.Name)
                $pm = @(Get-NetAdapterPowerManagement -Name $safeName -ErrorAction Stop |
                    Where-Object { [string]$_.Name -eq [string]$adapter.Name })
                # Microsoft documents other values as undefined unless overall power management
                # is enabled; never interpret an undefined child setting.
                if ($pm.Count -eq 1 -and (Get-PmEnum $pm[0].AllowComputerToTurnOffDevice) -eq 'enabled') {
                    $row.magic_power = Get-PmEnum $pm[0].WakeOnMagicPacket
                }
            } catch { }
            try {
                $properties = @(Get-NetAdapterAdvancedProperty -Name $safeName -RegistryKeyword '*WakeOnMagicPacket' -ErrorAction Stop |
                    Where-Object {
                        [string]$_.Name -eq [string]$adapter.Name -and
                        [string]$_.RegistryKeyword -eq '*WakeOnMagicPacket'
                    })
                if ($properties.Count -eq 1) {
                    $rv = @($properties[0].RegistryValue)
                    if ($rv.Count -eq 1) {
                        if ([string]$rv[0] -eq '0') { $row.magic_driver = 'disabled' }
                        elseif ([string]$rv[0] -eq '1') { $row.magic_driver = 'enabled' }
                    }
                }
            } catch { }
        }
        try {
            $description = [string]$adapter.InterfaceDescription
            if ($snapshot.powercfg_armed_query -eq 'ok' -and -not [string]::IsNullOrWhiteSpace($description)) {
                if (@($armed | ForEach-Object { ([string]$_).Trim() }) -contains $description.Trim()) {
                    # Exact description match, not a proof of S5 capability.
                    $row.wake_armed = 'listed'
                }
            }
        } catch { }
        # Only the enum fields above leave memory, never names, address info, raw errors or logs.
        $row
    }
)
$snapshot.adapters = @($rows)
$snapshot | ConvertTo-Json -Depth 5
