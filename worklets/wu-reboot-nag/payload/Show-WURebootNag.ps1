<#
.SYNOPSIS
    Windows Update pending-reboot nag - user session runner (Contoso EUC).

.DESCRIPTION
    Port of Intune remediation "TEST_Windows_Update_Notification"
    (2a318178-60c9-6990-1747-761823800c61). The Intune detection and remediation
    scripts are merged here into a single pass, because the 4-hour nag interval
    was always enforced by the HKCU marker rather than by the run cadence - so
    detect-then-toast in one script is behaviorally identical.

    Runs HOURLY in the logged-on user's session via scheduled task
    "\Contoso\WU Reboot Nag", which the Automox worklet installs and maintains.

    IT NEVER TOASTS UNLESS A RESTART IS GENUINELY OUTSTANDING. Five gates, all
    of which must pass (see Get-NagDecision, which is pure and unit-tested):
      1. Windows Update's own RebootRequired key is present.
      2. The OS corroborates a pending restart (CBS RebootPending /
         RebootInProgress / PendingFileRenameOperations). A lone WU key with no
         OS-level pending state is treated as stale and ignored.
      3. The restart can be SUBSTANTIATED - a real anchor was found. With no
         anchor we cannot say a restart is coming, so we say nothing.
      4. The estimated forced-restart time has not already passed (past that,
         the native non-dismissible Windows UX owns the conversation).
      5. No toast in the last $NagIntervalHours hours.
    Anything else is silence. Errors fail closed.

    READ-ONLY against all Windows Update policy surfaces. Writes only:
      - HKCU:\SOFTWARE\Contoso\WURebootNag           (throttle marker)
      - HKCU:\SOFTWARE\Classes\AppUserModelId\...   (toast sender identity)
      - %LOCALAPPDATA%\Contoso\WURebootNag\nag.log    (bounded local trace)

.NOTES
    Target: Windows 11, Windows PowerShell 5.1, ASCII only.
    PayloadVersion MUST match $PayloadVersion in the worklet's evaluation and
    remediation code, or the worklet redeploys this file.
    Set CONTOSO_NAG_DOTSOURCE=1 to load the functions without executing (tests).
#>

$PayloadVersion = '2.1.0'

# ---------------- Configuration (unchanged from the Intune original) --------
$NagIntervalHours   = 4
$GranthamFallbackHours = 24
$MarkerKey          = "HKCU:\SOFTWARE\Contoso\WURebootNag"
$MarkerName         = "LastToastUtc"
$Aumid              = "Contoso.IT.WindowsUpdate"
$AumidKeyPath       = "HKCU:\SOFTWARE\Classes\AppUserModelId\Contoso.IT.WindowsUpdate"
$SenderDisplayName  = "Contoso IT - Windows Update"
# ----------------------------------------------------------------------------

$RebootRequiredSub = "SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired"
$CbsPendingSub     = "SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending"
$CbsInProgressSub  = "SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootInProgress"
$SessionMgrSub     = "SYSTEM\CurrentControlSet\Control\Session Manager"
$PolicyManagerSub  = "SOFTWARE\Microsoft\PolicyManager\current\device\Update"
$UxStateSub        = "SOFTWARE\Microsoft\WindowsUpdate\UX\StateVariables"

$LogDir  = Join-Path $env:LOCALAPPDATA 'Contoso\WURebootNag'
$LogPath = Join-Path $LogDir 'nag.log'

function Write-Trace {
    param([string]$Message)
    try {
        if (-not (Test-Path $LogDir)) { New-Item -ItemType Directory -Path $LogDir -Force | Out-Null }
        $line = ("{0}  {1}" -f (Get-Date).ToUniversalTime().ToString('yyyy-MM-dd HH:mm:ss'), $Message)
        Add-Content -Path $LogPath -Value $line -Encoding ASCII
        $all = @(Get-Content -Path $LogPath -ErrorAction SilentlyContinue)
        if ($all.Count -gt 200) { Set-Content -Path $LogPath -Value ($all[-200..-1]) -Encoding ASCII }
    } catch { }
    Write-Output $Message
}

function Get-Hklm64 {
    # The staged task runs 64-bit, but open the explicit 64-bit view anyway so
    # this file behaves identically if it is ever invoked from a 32-bit host.
    [Microsoft.Win32.RegistryKey]::OpenBaseKey(
        [Microsoft.Win32.RegistryHive]::LocalMachine,
        [Microsoft.Win32.RegistryView]::Registry64)
}

function Test-SubKeyPresent {
    param([string]$SubKey)
    try {
        $k = (Get-Hklm64).OpenSubKey($SubKey)
        if ($null -ne $k) { $k.Close(); return $true }
        return $false
    } catch { return $false }
}

function Test-WUPendingReboot {
    # Windows Update's own signal. Deliberately NOT a generic pending-reboot
    # probe: this tool speaks only for Windows Update restarts, so an app
    # installer that sets CBS alone must never produce a toast.
    Test-SubKeyPresent -SubKey $RebootRequiredSub
}

function Test-OsRebootPendingCorroboration {
    <#
        Second opinion on gate 1. Windows normally deletes the WU RebootRequired
        key at restart, but an unclean shutdown or a servicing hiccup can leave
        it behind. If the OS shows no pending-restart state at all, treat the WU
        key as stale rather than nagging about a restart that is not owed.
    #>
    if (Test-SubKeyPresent -SubKey $CbsPendingSub)    { return $true }
    if (Test-SubKeyPresent -SubKey $CbsInProgressSub) { return $true }
    try {
        $k = (Get-Hklm64).OpenSubKey($SessionMgrSub)
        if ($null -ne $k) {
            $v = $k.GetValue('PendingFileRenameOperations')
            $k.Close()
            if ($null -ne $v -and @($v).Count -gt 0) { return $true }
        }
    } catch { }
    return $false
}

function Get-EstimatedForcedRestartUtc {
    <#
        Estimated forced-restart time for the CURRENT pending-reboot state, or
        $null when it cannot be substantiated.

        FIXED vs the Intune original. The original anchored on the NEWEST
        WindowsUpdateClient event 19 and excluded only Defender, so every
        Microsoft Store app update (which logs event 19 as
        "<12-char store id>-<PackageName>") pushed the advertised deadline
        forward by a full grantham period. Observed live 2026-08-13/14: one
        unbroken pending reboot advertised four different deadlines
        (Fri 11:44, Fri 1:04 PM, Fri 7:38 PM, Sat 9:52 AM) while Windows
        actually restarted at Fri 5:06 PM. Windows anchors on the OLDEST
        un-restarted update, not the newest.

        Anchor 1 (preferred): CurrentRebootRecognitionTime - the OS's own record
        of when the current pending-reboot state began. Does not move when a
        later update joins the same pending restart.
        Anchor 2 (fallback): the OLDEST qualifying event 19 since last boot,
        with Store-app installs filtered out.
        Returning $null is meaningful: the caller stays silent rather than
        asserting a restart it cannot evidence.
    #>
    param([int]$GranthamHoursDefault)

    $hklm = Get-Hklm64

    $granthamHours = $GranthamHoursDefault
    try {
        $k = $hklm.OpenSubKey($PolicyManagerSub)
        if ($null -ne $k) {
            $v = $k.GetValue('ConfigureDeadlineGranthamPeriod')
            if ($null -ne $v) { $granthamHours = [int]$v * 24 }
            $k.Close()
        }
    } catch { }

    $anchorUtc = $null

    try {
        $k = $hklm.OpenSubKey($UxStateSub)
        if ($null -ne $k) {
            $ms = $k.GetValue('CurrentRebootRecognitionTime')
            $k.Close()
            if ($null -ne $ms -and [double]$ms -gt 0) {
                $anchorUtc = [DateTimeOffset]::FromUnixTimeMilliseconds([int64]$ms).UtcDateTime
            }
        }
    } catch { }

    if ($null -eq $anchorUtc) {
        try {
            $boot = (Get-CimInstance Win32_OperatingSystem -ErrorAction Stop).LastBootUpTime
            $candidates = Get-WinEvent -FilterHashtable @{
                LogName      = "System"
                ProviderName = "Microsoft-Windows-WindowsUpdateClient"
                Id           = 19
            } -MaxEvents 200 -ErrorAction Stop |
                Where-Object {
                    $_.TimeCreated -ge $boot -and
                    $_.Message -notmatch 'Defender|Security Intelligence|KB2267602' -and
                    $_.Message -notmatch '\b9[A-Z0-9]{11}-'
                }
            if ($candidates) {
                $anchorUtc = ($candidates | Sort-Object TimeCreated | Select-Object -First 1).TimeCreated.ToUniversalTime()
            }
        } catch { }
    }

    if ($null -eq $anchorUtc) { return $null }
    return $anchorUtc.AddHours($granthamHours)
}

function Get-NagDecision {
    <#
        PURE decision function - no I/O, fully unit-testable. Returns an object
        with .Act (bool) and .Reason (string). Every "do not toast" path is
        named so the trace log explains itself.
    #>
    param(
        [bool]$WuPending,
        [bool]$OsCorroborated,
        [Nullable[datetime]]$DeadlineUtc,
        [datetime]$NowUtc,
        [Nullable[datetime]]$LastToastUtc,
        [int]$NagIntervalHours
    )

    if (-not $WuPending) {
        return [pscustomobject]@{ Act = $false; Reason = 'No Windows Update pending reboot.' }
    }
    if (-not $OsCorroborated) {
        return [pscustomobject]@{ Act = $false; Reason = 'WU RebootRequired key present but the OS shows no pending restart - treating the key as stale.' }
    }
    if ($null -eq $DeadlineUtc) {
        return [pscustomobject]@{ Act = $false; Reason = 'Pending restart could not be substantiated (no anchor) - staying silent rather than guessing.' }
    }
    if ($NowUtc -gt $DeadlineUtc) {
        return [pscustomobject]@{ Act = $false; Reason = 'Estimated forced restart time has passed. Native Windows UX owns the final warning.' }
    }
    if ($null -ne $LastToastUtc) {
        $hoursSince = ($NowUtc - $LastToastUtc).TotalHours
        if ($hoursSince -lt $NagIntervalHours) {
            return [pscustomobject]@{ Act = $false; Reason = ("Toast shown {0:N1} hours ago (interval is {1} hours)." -f $hoursSince, $NagIntervalHours) }
        }
    }
    return [pscustomobject]@{ Act = $true; Reason = 'Pending restart confirmed and nag interval elapsed.' }
}

# Test hook: load the functions without running the body.
if ($env:CONTOSO_NAG_DOTSOURCE -eq '1') { return }

try {
    $nowUtc = (Get-Date).ToUniversalTime()

    $wuPending = Test-WUPendingReboot

    # Clear the throttle marker as soon as the restart is satisfied, so the next
    # genuine pending restart is not throttled by a stale timestamp.
    if (-not $wuPending -and (Test-Path -Path $MarkerKey)) {
        Remove-ItemProperty -Path $MarkerKey -Name $MarkerName -ErrorAction SilentlyContinue
    }

    $osCorroborated = $false
    $deadlineUtc    = $null
    if ($wuPending) {
        $osCorroborated = Test-OsRebootPendingCorroboration
        if ($osCorroborated) {
            $deadlineUtc = Get-EstimatedForcedRestartUtc -GranthamHoursDefault $GranthamFallbackHours
        }
    }

    $lastToastUtc = $null
    if (Test-Path -Path $MarkerKey) {
        $raw = (Get-ItemProperty -Path $MarkerKey -Name $MarkerName -ErrorAction SilentlyContinue).$MarkerName
        if ($raw) {
            try {
                $lastToastUtc = [datetime]::ParseExact(
                    $raw, "yyyy-MM-dd HH:mm:ss",
                    [System.Globalization.CultureInfo]::InvariantCulture)
            } catch { $lastToastUtc = $null }
        }
    }

    $decision = Get-NagDecision -WuPending $wuPending -OsCorroborated $osCorroborated `
        -DeadlineUtc $deadlineUtc -NowUtc $nowUtc -LastToastUtc $lastToastUtc `
        -NagIntervalHours $NagIntervalHours

    if (-not $decision.Act) {
        Write-Trace ("No toast: " + $decision.Reason)
        exit 0
    }

    # Build the message - wording identical to the Intune original. A deadline
    # is guaranteed non-null here; the no-anchor case never reaches this point.
    $line1 = "Restart required to finish installing security updates"
    $hoursLeft     = [math]::Round(($deadlineUtc - $nowUtc).TotalHours, 0)
    $localDeadline = $deadlineUtc.ToLocalTime().ToString("ddd h:mm tt", [System.Globalization.CultureInfo]::InvariantCulture)

    if ($hoursLeft -lt 1) {
        $line2 = ("Windows will force a restart around {0} (less than 1 hour from now). Please restart as soon as possible." -f $localDeadline)
    }
    else {
        $line2 = ("Windows will force a restart around {0} (about {1} hours from now). Restart now or schedule a time that suits you." -f $localDeadline, $hoursLeft)
    }

    # Friendly sender identity so the toast does not say "Windows PowerShell".
    if (-not (Test-Path -Path $AumidKeyPath)) { New-Item -Path $AumidKeyPath -Force | Out-Null }
    New-ItemProperty -Path $AumidKeyPath -Name "DisplayName" -Value $SenderDisplayName -PropertyType String -Force | Out-Null

    [Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime] | Out-Null
    [Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, ContentType = WindowsRuntime] | Out-Null

    $line1Safe = [System.Security.SecurityElement]::Escape($line1)
    $line2Safe = [System.Security.SecurityElement]::Escape($line2)

    $toastXml = @"
<toast scenario="reminder" activationType="protocol" launch="ms-settings:windowsupdate">
  <visual>
    <binding template="ToastGeneric">
      <text>$line1Safe</text>
      <text>$line2Safe</text>
    </binding>
  </visual>
  <actions>
    <action content="Restart options" activationType="protocol" arguments="ms-settings:windowsupdate" />
    <action content="Dismiss" activationType="system" arguments="dismiss" />
  </actions>
  <audio src="ms-winsoundevent:Notification.Default" />
</toast>
"@

    $xmlDoc = New-Object Windows.Data.Xml.Dom.XmlDocument
    $xmlDoc.LoadXml($toastXml)
    $toast = [Windows.UI.Notifications.ToastNotification]::new($xmlDoc)
    [Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier($Aumid).Show($toast)

    if (-not (Test-Path -Path $MarkerKey)) { New-Item -Path $MarkerKey -Force | Out-Null }
    $stamp = $nowUtc.ToString("yyyy-MM-dd HH:mm:ss", [System.Globalization.CultureInfo]::InvariantCulture)
    New-ItemProperty -Path $MarkerKey -Name $MarkerName -Value $stamp -PropertyType String -Force | Out-Null

    Write-Trace ("Toast shown at {0} UTC. Message: {1}" -f $stamp, $line2)
    exit 0
}
catch {
    # Fail closed: an error must never result in user-facing noise.
    Write-Trace ("Nag error, standing down: " + $_.Exception.Message)
    exit 0
}
