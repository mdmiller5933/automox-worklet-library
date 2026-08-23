$ErrorActionPreference = 'SilentlyContinue'

# Restore WU Setting - remediation v2 (2026-08-20)
# v2 changes vs the deployed v1 (policy 501110):
#   1. Honest exit codes: any failed registry/service operation -> exit 1 (v1 always exited 0).
#   2. Re-apply tripwire: after removing values, wait and re-read the AU key; if the values are
#      back, an active enforcer re-wrote them (the 2026-05-27 Automox "-c=off" wave re-tattooed
#      devices 18s after cleanup) -> report and exit 1 instead of reporting success.
#   3. Forensic breadcrumb: log the AU key LastWriteTime before/after so the events feed carries
#      write-time evidence.
#   4. Optional post-fix scan kick (UsoClient StartScan) so months-frozen devices rescan promptly.
#      Scan only - install/reboot behavior still belongs to the Intune ring.
# Detection/removal surface is unchanged from v1.

# -----------------------------
# Behavior switches
# -----------------------------

# Remove legacy WSUS / scan-source settings from HKLM\SOFTWARE\Policies.
$RemoveLegacyUpdateSource = $true

# Optional safety filter. Leave blank to clean any legacy WSUS source.
# Example: 'wsus\.contoso\.com'
$LegacyUpdateSourceMatch = ''

# Skip devices that still have ConfigMgr client installed.
$SkipConfigMgrClients = $true

# Your Intune ring uses "Microsoft product updates = Allow".
# This means AllowMUUpdateService=0 in legacy policy is treated as a conflict.
$DesiredAllowMicrosoftUpdate = $true

# Default false means AUOptions in legacy GPO policy will be removed
# even if Intune AllowAutoUpdate exists in PolicyManager.
# Set to true only if you confirm Intune is intentionally writing AUOptions on your devices.
$PreserveLegacyAUOptionsWhenMdmAllowAutoUpdateExists = $false

# Remove old AU scheduling/restart/detection policy values that can distort Intune/WUfB behavior.
$CleanLegacyAuTimingPolicies = $true

# Report active MDM/Intune values that are still wrong. Remediation will not delete PolicyManager values.
$WarnOnActiveMdmConflicts = $true

# Kick a Windows Update scan (UsoClient StartScan) after a successful cleanup so long-frozen
# devices rescan promptly instead of waiting for the next USO cadence. Scan only - installs and
# restarts still follow the Intune update ring (deferral + deadline + grantham).
$TriggerScanAfterFix = $true

# After removing values, wait this long and re-read the AU key. If removed values are back, an
# active enforcer (e.g. the Automox group directive "Disable OS automatic updates", agent event
# "system.group.action -c=off") re-applied them - fail loudly instead of reporting success.
# 30s would have caught the 2026-05-27 re-tattoo, which landed 18s after cleanup.
$ReapplyTripwireSeconds = 30

$RequiredPages = @(
    'windowsupdate',
    'windowsupdate-action',
    'windowsupdate-activehours',
    'windowsupdate-options',
    'windowsupdate-optionalupdates',
    'windowsupdate-restartoptions',
    'windowsupdate-seekerondemand',
    'windowsupdate-history',
    'delivery-optimization',
    'delivery-optimization-activity',
    'delivery-optimization-advanced'
)

$RegView = if ([Environment]::Is64BitOperatingSystem) {
    [Microsoft.Win32.RegistryView]::Registry64
} else {
    [Microsoft.Win32.RegistryView]::Default
}

$HKLM = [Microsoft.Win32.RegistryKey]::OpenBaseKey(
    [Microsoft.Win32.RegistryHive]::LocalMachine,
    $RegView
)

$HKU = [Microsoft.Win32.RegistryKey]::OpenBaseKey(
    [Microsoft.Win32.RegistryHive]::Users,
    $RegView
)

$script:ChangeCount = 0
$script:FailCount = 0
$script:RemovedCount = 0
$script:Changes = New-Object System.Collections.Generic.List[string]

$RegTimeSource = @"
using System;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
public class AmoxRegTime {
  [DllImport("advapi32.dll", CharSet=CharSet.Unicode)]
  public static extern int RegQueryInfoKey(SafeRegistryHandle hKey, IntPtr a, IntPtr b, IntPtr c, IntPtr d, IntPtr e, IntPtr f, IntPtr g, IntPtr h, IntPtr i, IntPtr j, out long ft);
}
"@
$script:RegTimeAvailable = $false
try {
    Add-Type -TypeDefinition $RegTimeSource -ErrorAction Stop
    $script:RegTimeAvailable = $true
} catch {}

function Add-Change {
    param([string]$Message)

    $script:ChangeCount++

    if ($script:Changes.Count -lt 40) {
        [void]$script:Changes.Add($Message)
    }
}

function Add-Failure {
    param([string]$Message)

    $script:FailCount++
    Add-Change $Message
}

function Get-RegValue {
    param(
        [Microsoft.Win32.RegistryKey]$Hive,
        [string]$Path,
        [string]$Name
    )

    $key = $Hive.OpenSubKey($Path)

    if (-not $key) {
        return [pscustomobject]@{
            Exists = $false
            Value  = $null
        }
    }

    try {
        if ($key.GetValueNames() -contains $Name) {
            return [pscustomobject]@{
                Exists = $true
                Value  = $key.GetValue($Name)
            }
        }
    } finally {
        $key.Close()
    }

    return [pscustomobject]@{
        Exists = $false
        Value  = $null
    }
}

function Test-RegKey {
    param(
        [Microsoft.Win32.RegistryKey]$Hive,
        [string]$Path
    )

    $key = $Hive.OpenSubKey($Path)

    if ($key) {
        $key.Close()
        return $true
    }

    return $false
}

function Get-AuKeyState {
    # Returns the AU policy key's current value names and its LastWriteTime (UTC ISO string).
    $state = [pscustomobject]@{
        Exists       = $false
        ValueNames   = @()
        LastWriteUtc = $null
    }

    $key = $HKLM.OpenSubKey('SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU')

    if (-not $key) {
        return $state
    }

    try {
        $state.Exists = $true
        $state.ValueNames = @($key.GetValueNames())

        if ($script:RegTimeAvailable) {
            [long]$ft = 0
            $null = [AmoxRegTime]::RegQueryInfoKey($key.Handle, [IntPtr]::Zero, [IntPtr]::Zero, [IntPtr]::Zero, [IntPtr]::Zero, [IntPtr]::Zero, [IntPtr]::Zero, [IntPtr]::Zero, [IntPtr]::Zero, [IntPtr]::Zero, [IntPtr]::Zero, [ref]$ft)
            if ($ft -gt 0) {
                $state.LastWriteUtc = [datetime]::FromFileTimeUtc($ft).ToString('o')
            }
        }
    } finally {
        $key.Close()
    }

    return $state
}

function Remove-RegValue {
    param(
        [Microsoft.Win32.RegistryKey]$Hive,
        [string]$Path,
        [string]$Name,
        [string]$Message
    )

    $value = Get-RegValue $Hive $Path $Name

    if (-not $value.Exists) {
        return
    }

    $key = $Hive.OpenSubKey($Path, $true)

    if (-not $key) {
        Add-Failure "Unable to open registry path for write: $Path"
        return
    }

    try {
        $key.DeleteValue($Name, $false)
        $script:RemovedCount++
        Add-Change $Message
    } catch {
        Add-Failure "Failed to remove $Name from $Path"
    } finally {
        $key.Close()
    }
}

function Remove-RegValueIfNonZero {
    param(
        [Microsoft.Win32.RegistryKey]$Hive,
        [string]$Path,
        [string]$Name,
        [string]$Message
    )

    $value = Get-RegValue $Hive $Path $Name

    if ($value.Exists -and [string]$value.Value -ne '' -and [string]$value.Value -ne '0') {
        Remove-RegValue $Hive $Path $Name $Message
    }
}

function Remove-RegValueIfEquals {
    param(
        [Microsoft.Win32.RegistryKey]$Hive,
        [string]$Path,
        [string]$Name,
        [string]$Expected,
        [string]$Message
    )

    $value = Get-RegValue $Hive $Path $Name

    if ($value.Exists -and [string]$value.Value -eq $Expected) {
        Remove-RegValue $Hive $Path $Name $Message
    }
}

function Set-RegString {
    param(
        [Microsoft.Win32.RegistryKey]$Hive,
        [string]$Path,
        [string]$Name,
        [string]$Value,
        [string]$Message
    )

    $key = $Hive.CreateSubKey($Path)

    if (-not $key) {
        Add-Failure "Failed to set $Name"
        return
    }

    try {
        $key.SetValue($Name, $Value, [Microsoft.Win32.RegistryValueKind]::String)
        Add-Change $Message
    } catch {
        Add-Failure "Failed to set $Name"
    } finally {
        $key.Close()
    }
}

function Get-SettingsTokens {
    param([string]$Text)

    return @(
        $Text -split ';' |
            ForEach-Object { $_.Trim().ToLowerInvariant() } |
            Where-Object { $_ }
    )
}

function Test-WindowsUpdateToken {
    param([string]$Token)

    return (
        $Token -eq 'windowsupdate' -or
        $Token -like 'windowsupdate-*' -or
        $Token -eq 'delivery-optimization' -or
        $Token -like 'delivery-optimization-*'
    )
}

function Repair-SettingsVisibility {
    param(
        [Microsoft.Win32.RegistryKey]$Hive,
        [string]$Path,
        [string]$Scope
    )

    $setting = Get-RegValue $Hive $Path 'SettingsPageVisibility'

    if (-not $setting.Exists) {
        return
    }

    $current = [string]$setting.Value

    if ([string]::IsNullOrWhiteSpace($current)) {
        Remove-RegValue $Hive $Path 'SettingsPageVisibility' "$Scope blank settings visibility policy removed"
        return
    }

    if ($current -match '^\s*hide\s*:(.*)$') {
        $tokens = Get-SettingsTokens $Matches[1]
        $kept = @($tokens | Where-Object { -not (Test-WindowsUpdateToken $_) })

        if ($kept.Count -eq $tokens.Count) {
            return
        }

        if ($kept.Count -eq 0) {
            Remove-RegValue $Hive $Path 'SettingsPageVisibility' "$Scope Windows Update hide policy removed"
        } else {
            Set-RegString $Hive $Path 'SettingsPageVisibility' "hide:$($kept -join ';')" "$Scope Windows Update pages removed from hide policy"
        }

        return
    }

    if ($current -match '^\s*showonly\s*:(.*)$') {
        $tokens = Get-SettingsTokens $Matches[1]
        $newList = New-Object System.Collections.Generic.List[string]

        foreach ($token in $tokens) {
            if (-not $newList.Contains($token)) {
                [void]$newList.Add($token)
            }
        }

        foreach ($page in $RequiredPages) {
            if (-not $newList.Contains($page)) {
                [void]$newList.Add($page)
            }
        }

        $newValue = "showonly:$($newList -join ';')"

        if ($newValue -ne $current) {
            Set-RegString $Hive $Path 'SettingsPageVisibility' $newValue "$Scope Windows Update pages added to showonly policy"
        }
    }
}

function Test-ConfigMgrClient {
    if (Get-Service -Name 'CcmExec' -ErrorAction SilentlyContinue) {
        return $true
    }

    return (Test-RegKey $HKLM 'SOFTWARE\Microsoft\CCM')
}

function Allow-LegacySourceCleanup {
    if (-not $RemoveLegacyUpdateSource) {
        return $false
    }

    if ([string]::IsNullOrWhiteSpace($LegacyUpdateSourceMatch)) {
        return $true
    }

    $server = Get-RegValue $HKLM 'SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate' 'WUServer'

    if (-not $server.Exists -or [string]::IsNullOrWhiteSpace([string]$server.Value)) {
        return $true
    }

    return ([string]$server.Value -match $LegacyUpdateSourceMatch)
}

function Test-ExpiredDate {
    param($Value)

    if ([string]::IsNullOrWhiteSpace([string]$Value)) {
        return $false
    }

    $date = [datetimeoffset]::MinValue

    if ([datetimeoffset]::TryParse([string]$Value, [ref]$date)) {
        return ($date.UtcDateTime -lt (Get-Date).ToUniversalTime())
    }

    return $false
}

function Remove-ExpiredPauseValues {
    param([string]$Path)

    $items = @(
        @{ End = 'PauseFeatureUpdatesEndTime'; Start = 'PauseFeatureUpdatesStartTime' },
        @{ End = 'PauseQualityUpdatesEndTime'; Start = 'PauseQualityUpdatesStartTime' },
        @{ End = 'PauseUpdatesExpiryTime'; Start = 'PauseUpdatesStartTime' }
    )

    foreach ($item in $items) {
        $endValue = Get-RegValue $HKLM $Path $item.End

        if ($endValue.Exists -and (Test-ExpiredDate $endValue.Value)) {
            Remove-RegValue $HKLM $Path $item.End "Expired Windows Update pause value removed: $($item.End)"
            Remove-RegValue $HKLM $Path $item.Start "Stale Windows Update pause start value removed: $($item.Start)"
        }
    }
}

function Test-MdmUpdatePolicyPresent {
    param([string]$Name)

    $value = Get-RegValue $HKLM $PolicyManager $Name
    return $value.Exists
}

function Remove-LegacyAUPolicies {
    Remove-RegValueIfNonZero $HKLM $AU 'NoAutoUpdate' 'Legacy NoAutoUpdate removed'

    $mdmAllowAutoUpdatePresent = Test-MdmUpdatePolicyPresent 'AllowAutoUpdate'

    if (-not ($PreserveLegacyAUOptionsWhenMdmAllowAutoUpdateExists -and $mdmAllowAutoUpdatePresent)) {
        Remove-RegValue $HKLM $AU 'AUOptions' 'Legacy AUOptions removed'
    } else {
        Add-Change 'Legacy AUOptions preserved because PreserveLegacyAUOptionsWhenMdmAllowAutoUpdateExists is true and MDM AllowAutoUpdate exists'
    }

    if ($DesiredAllowMicrosoftUpdate) {
        Remove-RegValueIfEquals $HKLM $AU 'AllowMUUpdateService' '0' 'Legacy AllowMUUpdateService=0 removed'
    }

    if ($CleanLegacyAuTimingPolicies) {
        $legacyAuTimingValues = @(
            'ScheduledInstallDay',
            'ScheduledInstallTime',
            'ScheduledInstallEveryWeek',
            'ScheduledInstallFirstWeek',
            'ScheduledInstallSecondWeek',
            'ScheduledInstallThirdWeek',
            'ScheduledInstallFourthWeek',
            'DetectionFrequencyEnabled',
            'DetectionFrequency',
            'NoAutoRebootWithLoggedOnUsers',
            'AlwaysAutoRebootAtScheduledTime',
            'AlwaysAutoRebootAtScheduledTimeMinutes',
            'RescheduleWaitTime',
            'RescheduleWaitTimeEnabled',
            'RebootRelaunchTimeout',
            'RebootRelaunchTimeoutEnabled',
            'RebootWarningTimeout',
            'RebootWarningTimeoutEnabled',
            'AutoInstallMinorUpdates',
            'IncludeRecommendedUpdates'
        )

        foreach ($name in $legacyAuTimingValues) {
            Remove-RegValue $HKLM $AU $name "Legacy AU scheduling/restart policy removed: $name"
        }
    }
}

function Repair-ScanSourcePolicy {
    $removedWsusSource = $false
    $removedUnexpectedSource = $false

    foreach ($name in $ScanSourceNames) {
        $value = Get-RegValue $HKLM $WU $name

        if ($value.Exists -and [string]$value.Value -eq '1') {
            Remove-RegValue $HKLM $WU $name "WSUS scan-source policy removed: $name"
            $removedWsusSource = $true
        } elseif ($value.Exists -and [string]$value.Value -ne '0') {
            Remove-RegValue $HKLM $WU $name "Unexpected scan-source policy value removed: $name"
            $removedUnexpectedSource = $true
        }
    }

    $remaining = @()

    foreach ($name in $ScanSourceNames) {
        $value = Get-RegValue $HKLM $WU $name

        if ($value.Exists) {
            $remaining += $name
        }
    }

    $useClassAU = Get-RegValue $HKLM $AU 'UseUpdateClassPolicySource'
    $useClassWU = Get-RegValue $HKLM $WU 'UseUpdateClassPolicySource'

    $useClassEnabled = (
        ($useClassAU.Exists -and [string]$useClassAU.Value -ne '' -and [string]$useClassAU.Value -ne '0') -or
        ($useClassWU.Exists -and [string]$useClassWU.Value -ne '' -and [string]$useClassWU.Value -ne '0')
    )

    $partialScanSource = $false

    if ($remaining.Count -gt 0 -and $remaining.Count -lt $ScanSourceNames.Count) {
        $partialScanSource = $true
    }

    if ($removedWsusSource -or $removedUnexpectedSource) {
        $partialScanSource = $true
    }

    if ($useClassEnabled -and $remaining.Count -eq 0) {
        Remove-RegValue $HKLM $AU 'UseUpdateClassPolicySource' 'Orphaned UseUpdateClassPolicySource removed from AU'
        Remove-RegValue $HKLM $WU 'UseUpdateClassPolicySource' 'Orphaned UseUpdateClassPolicySource removed from WU'
        return
    }

    if ($partialScanSource) {
        Remove-RegValue $HKLM $AU 'UseUpdateClassPolicySource' 'Partial scan-source class policy removed from AU'
        Remove-RegValue $HKLM $WU 'UseUpdateClassPolicySource' 'Partial scan-source class policy removed from WU'

        foreach ($name in $remaining) {
            Remove-RegValue $HKLM $WU $name "Partial scan-source value removed: $name"
        }
    }

    $after = @()

    foreach ($name in $ScanSourceNames) {
        $value = Get-RegValue $HKLM $WU $name

        if ($value.Exists) {
            $after += $name
        }
    }

    if ($after.Count -eq 0) {
        Remove-RegValue $HKLM $AU 'UseUpdateClassPolicySource' 'Orphaned UseUpdateClassPolicySource removed from AU'
        Remove-RegValue $HKLM $WU 'UseUpdateClassPolicySource' 'Orphaned UseUpdateClassPolicySource removed from WU'
    }
}

function Add-ActiveMdmUpdatePolicyWarnings {
    if (-not $WarnOnActiveMdmConflicts) {
        return
    }

    $badNonZeroMdmValues = @(
        @{ Name = 'SetDisableUXWUAccess'; Message = 'Active MDM policy still blocks Windows Update UI; fix upstream Intune policy' },
        @{ Name = 'DisableWindowsUpdateAccess'; Message = 'Active MDM policy still blocks Windows Update access; fix upstream Intune policy' },
        @{ Name = 'DoNotConnectToWindowsUpdateInternetLocations'; Message = 'Active MDM policy still blocks Windows Update Internet locations; fix upstream Intune policy' }
    )

    foreach ($item in $badNonZeroMdmValues) {
        $value = Get-RegValue $HKLM $PolicyManager $item.Name

        if ($value.Exists -and [string]$value.Value -ne '' -and [string]$value.Value -ne '0') {
            Add-Change $item.Message
        }
    }

    foreach ($name in @('UpdateServiceUrl', 'UpdateServiceUrlAlternate')) {
        $value = Get-RegValue $HKLM $PolicyManager $name

        if ($value.Exists -and -not [string]::IsNullOrWhiteSpace([string]$value.Value)) {
            Add-Change "Active MDM policy sets $name; verify Intune is not pointing device to WSUS"
        }
    }

    foreach ($name in $ScanSourceNames) {
        $value = Get-RegValue $HKLM $PolicyManager $name

        if ($value.Exists -and [string]$value.Value -eq '1') {
            Add-Change "Active MDM scan-source policy sends $name to WSUS; fix upstream Intune policy"
        }
    }

    $allowAutoUpdate = Get-RegValue $HKLM $PolicyManager 'AllowAutoUpdate'

    if ($allowAutoUpdate.Exists -and [string]$allowAutoUpdate.Value -eq '5') {
        Add-Change 'Active MDM AllowAutoUpdate=5 turns off automatic updates; fix upstream Intune policy'
    }

    if ($DesiredAllowMicrosoftUpdate) {
        $allowMu = Get-RegValue $HKLM $PolicyManager 'AllowMUUpdateService'

        if ($allowMu.Exists -and [string]$allowMu.Value -eq '0') {
            Add-Change 'Active MDM AllowMUUpdateService=0 blocks Microsoft product updates; fix upstream Intune policy'
        }
    }
}

if ($SkipConfigMgrClients -and (Test-ConfigMgrClient)) {
    Write-Output 'Skipped: ConfigMgr client detected.'
    exit 0
}

$WU = 'SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate'
$AU = 'SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU'
$Explorer = 'SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer'
$LegacyWU = 'SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\WindowsUpdate'
$PolicyManager = 'SOFTWARE\Microsoft\PolicyManager\current\device\Update'

$ScanSourceNames = @(
    'SetPolicyDrivenUpdateSourceForDriverUpdates',
    'SetPolicyDrivenUpdateSourceForFeatureUpdates',
    'SetPolicyDrivenUpdateSourceForQualityUpdates',
    'SetPolicyDrivenUpdateSourceForOtherUpdates'
)

$auBefore = Get-AuKeyState
Write-Output "AU key before: exists=$($auBefore.Exists) values=[$($auBefore.ValueNames -join ',')] lastWriteUtc=$($auBefore.LastWriteUtc)"

Repair-SettingsVisibility $HKLM $Explorer 'Machine'

Remove-RegValueIfNonZero $HKLM $WU 'SetDisableUXWUAccess' 'Windows Update UI access block removed'
Remove-RegValueIfNonZero $HKLM $WU 'DisableWindowsUpdateAccess' 'Windows Update access block removed'
Remove-RegValueIfNonZero $HKLM $LegacyWU 'DisableWindowsUpdateAccess' 'Legacy Windows Update block removed'
Remove-RegValueIfNonZero $HKLM $LegacyWU 'DisableWindowsUpdateAccessMode' 'Legacy Windows Update access mode removed'
Remove-RegValueIfNonZero $HKLM $Explorer 'NoWindowsUpdate' 'Windows Update UI hide setting removed'
Remove-RegValueIfNonZero $HKLM $WU 'DisableOSUpgrade' 'Legacy OS upgrade block removed'

Remove-LegacyAUPolicies

if (Allow-LegacySourceCleanup) {
    Remove-RegValueIfEquals $HKLM $AU 'UseWUServer' '1' 'Legacy WSUS source removed'
    Remove-RegValue $HKLM $WU 'WUServer' 'Legacy WSUS server removed'
    Remove-RegValue $HKLM $WU 'WUStatusServer' 'Legacy WSUS status server removed'
    Remove-RegValue $HKLM $WU 'UpdateServiceUrl' 'Legacy update service URL removed'
    Remove-RegValue $HKLM $WU 'UpdateServiceUrlAlternate' 'Legacy alternate update service URL removed'
    Remove-RegValueIfEquals $HKLM $WU 'DoNotConnectToWindowsUpdateInternetLocations' '1' 'Public Windows Update endpoint block removed'
    Remove-RegValueIfEquals $HKLM $WU 'DisableDualScan' '1' 'Legacy dual-scan block removed'
    Remove-RegValue $HKLM $WU 'TargetGroup' 'Legacy WSUS target group removed'
    Remove-RegValueIfEquals $HKLM $WU 'TargetGroupEnabled' '1' 'Legacy WSUS targeting removed'

    Repair-ScanSourcePolicy
}

foreach ($path in @(
    'SOFTWARE\Microsoft\WindowsUpdate\UX\Settings',
    'SOFTWARE\Microsoft\WindowsUpdate\UpdatePolicy\Settings'
)) {
    Remove-ExpiredPauseValues $path
}

foreach ($sid in $HKU.GetSubKeyNames()) {
    if ($sid -notmatch '^(S-1-5-21-|S-1-12-1-)' -or $sid -match '_Classes$') {
        continue
    }

    Repair-SettingsVisibility $HKU "$sid\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer" 'User'
    Remove-RegValueIfNonZero $HKU "$sid\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer" 'NoWindowsUpdate' 'User Windows Update UI hide setting removed'
    Remove-RegValueIfNonZero $HKU "$sid\Software\Microsoft\Windows\CurrentVersion\Policies\WindowsUpdate" 'DisableWindowsUpdateAccess' 'User Windows Update block removed'
    Remove-RegValueIfNonZero $HKU "$sid\Software\Microsoft\Windows\CurrentVersion\Policies\WindowsUpdate" 'DisableWindowsUpdateAccessMode' 'User Windows Update access mode removed'
    Remove-RegValueIfNonZero $HKU "$sid\Software\Policies\Microsoft\Windows\WindowsUpdate" 'SetDisableUXWUAccess' 'User Windows Update UI access block removed'
    Remove-RegValueIfNonZero $HKU "$sid\Software\Policies\Microsoft\Windows\WindowsUpdate" 'DisableWindowsUpdateAccess' 'User Windows Update access block removed'
}

$serviceDefaults = @{
    'wuauserv'     = 'demand'
    'bits'         = 'demand'
    'UsoSvc'       = 'auto'
    'DoSvc'        = 'delayed-auto'
    'cryptsvc'     = 'auto'
    'WaaSMedicSvc' = 'demand'
}

foreach ($svcName in $serviceDefaults.Keys) {
    $service = Get-CimInstance Win32_Service -Filter "Name='$svcName'" -ErrorAction SilentlyContinue

    if ($service -and $service.StartMode -eq 'Disabled') {
        $desired = $serviceDefaults[$svcName]
        $result = & "$env:windir\System32\sc.exe" config $svcName start= $desired 2>&1

        if ($LASTEXITCODE -eq 0) {
            Add-Change "$svcName startup changed from Disabled to $desired"
        } else {
            Add-Failure "$svcName startup could not be changed"
        }
    }
}

Add-ActiveMdmUpdatePolicyWarnings

# ---------------------------------------------------------------------------
# Post-cleanup verification: catch an active enforcer re-writing the values.
# The 2026-05-27 Automox group directive ("-c=off") re-tattooed NoAutoUpdate=1
# + AUOptions=2 within 18 seconds of this worklet's removal and v1 never knew.
# ---------------------------------------------------------------------------
$scanRequested = $false

if ($script:RemovedCount -gt 0) {
    Start-Sleep -Seconds $ReapplyTripwireSeconds

    $auAfter = Get-AuKeyState
    $watchNames = @('NoAutoUpdate', 'AUOptions', 'UseWUServer')
    $reborn = @($watchNames | Where-Object { $auAfter.ValueNames -contains $_ })

    if ($reborn.Count -gt 0) {
        Write-Output "Remediation complete. Changes or warnings: $script:ChangeCount"

        foreach ($change in $script:Changes) {
            Write-Output $change
        }

        Write-Output "TRIPWIRE FAILED: $($reborn -join ', ') reappeared within $ReapplyTripwireSeconds seconds (AU key lastWriteUtc=$($auAfter.LastWriteUtc))."
        Write-Output 'An active enforcer is re-writing WU policy on this device. Check the Automox group "OS Patch Management" setting (Disable OS automatic updates = agent writes NoAutoUpdate=1, event system.group.action -c=off) before re-running.'
        exit 1
    }

    Write-Output "Post-cleanup verification passed: removed values still absent after $ReapplyTripwireSeconds seconds (AU key lastWriteUtc=$($auAfter.LastWriteUtc))."

    if ($TriggerScanAfterFix) {
        try {
            $uso = Join-Path $env:windir 'Sysnative\UsoClient.exe'

            if (-not (Test-Path $uso)) {
                $uso = Join-Path $env:windir 'System32\UsoClient.exe'
            }

            if (Test-Path $uso) {
                Start-Process -FilePath $uso -ArgumentList 'StartScan' -WindowStyle Hidden
                $scanRequested = $true
                Add-Change 'Windows Update scan requested (UsoClient StartScan)'
            } else {
                Add-Change 'UsoClient.exe not found; no scan requested'
            }
        } catch {
            Add-Change "Scan request failed: $($_.Exception.Message)"
        }
    }
}

Write-Output "Remediation complete. Changes or warnings: $script:ChangeCount"

foreach ($change in $script:Changes) {
    Write-Output $change
}

if ($script:ChangeCount -gt $script:Changes.Count) {
    Write-Output "Additional changes or warnings omitted: $($script:ChangeCount - $script:Changes.Count)"
}

if ($script:FailCount -gt 0) {
    Write-Output "Remediation FAILED: $script:FailCount operation(s) could not be completed. See lines above."
    exit 1
}

if ($scanRequested) {
    Write-Output 'A Windows Update scan was requested; installs and restarts still follow the Intune update ring. No installation or reboot was requested by this worklet.'
} else {
    Write-Output 'No Microsoft Update service removal, update scan, update installation, or reboot was requested.'
}

exit 0
