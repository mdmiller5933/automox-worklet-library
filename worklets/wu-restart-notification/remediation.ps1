<#
=====================================================================
 Enable Windows Update Restart Notifications :: REMEDIATION
=====================================================================
 Purpose:
   Enable the user-facing Windows Update setting:
   "Notify me when a restart is required to finish updating."

 Behavior:
   - Sets the Windows Update UX restart-notification DWORDs to 1.
   - If the legacy policy value that turns off auto-restart notifications
     already exists and is set to 1, changes it to 0.
   - Does not reboot, restart services, install software, or touch update
     rings/deadlines.

 Scope guard:
   This Worklet is intended for the Intune-Pilot group and the single
   pilot serial SN0079 until Avery explicitly approves expansion.
#>

$ErrorActionPreference = 'Stop'

$UxPath = 'HKLM:\SOFTWARE\Microsoft\WindowsUpdate\UX\Settings'
$PolicyPath = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate'
$UxValueNames = @('RestartNotificationsAllowed2', 'RestartNotificationsAllowed')
$BlockingPolicyName = 'SetAutoRestartNotificationDisable'

function Get-DwordValue {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][string]$Name
    )

    if (-not (Test-Path -Path $Path)) {
        return $null
    }

    $property = Get-ItemProperty -Path $Path -Name $Name -ErrorAction SilentlyContinue
    if ($null -eq $property) {
        return $null
    }

    return $property.$Name
}

try {
    Write-Output "Enabling Windows Update restart-required notifications."

    if (-not (Test-Path -Path $UxPath)) {
        New-Item -Path $UxPath -Force | Out-Null
    }

    foreach ($name in $UxValueNames) {
        New-ItemProperty -Path $UxPath -Name $name -Value 1 -PropertyType DWord -Force | Out-Null
        Write-Output ("Set {0}\{1}=1" -f $UxPath, $name)
    }

    $blockingPolicy = Get-DwordValue -Path $PolicyPath -Name $BlockingPolicyName
    if ($blockingPolicy -eq 1) {
        Set-ItemProperty -Path $PolicyPath -Name $BlockingPolicyName -Value 0 -Type DWord
        Write-Output ("Changed {0}\{1} from 1 to 0 so restart notifications are not blocked." -f $PolicyPath, $BlockingPolicyName)
    }
    elseif ($null -ne $blockingPolicy) {
        Write-Output ("No blocking policy change needed: {0}\{1}={2}" -f $PolicyPath, $BlockingPolicyName, $blockingPolicy)
    }
    else {
        Write-Output "No blocking auto-restart notification policy value was present."
    }

    $verificationFailures = @()
    foreach ($name in $UxValueNames) {
        $value = Get-DwordValue -Path $UxPath -Name $name
        if ($value -ne 1) {
            $verificationFailures += ("{0}\{1} is {2}, expected 1" -f $UxPath, $name, $(if ($null -eq $value) { 'missing' } else { $value }))
        }
    }

    $blockingPolicyAfter = Get-DwordValue -Path $PolicyPath -Name $BlockingPolicyName
    if ($blockingPolicyAfter -eq 1) {
        $verificationFailures += ("{0}\{1} is still 1" -f $PolicyPath, $BlockingPolicyName)
    }

    if ($verificationFailures.Count -gt 0) {
        Write-Output "Verification failed:"
        $verificationFailures | ForEach-Object { Write-Output ("  - " + $_) }
        exit 1
    }

    Write-Output "SUCCESS: Windows Update restart-required notifications are enabled."
    exit 0
}
catch {
    Write-Output ("Remediation error: " + $_.Exception.Message)
    exit 1
}
