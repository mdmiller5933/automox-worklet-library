<#
=====================================================================
 Enable Windows Update Restart Notifications :: EVALUATION
=====================================================================
 Purpose:
   Ensure Windows Update restart-required notifications are enabled for
   the Intune Autopatch pilot transition.

 Automox contract:
   exit 0 -> COMPLIANT      (setting already enabled)
   exit 1 -> NON-COMPLIANT  (run remediation)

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
    $findings = @()

    foreach ($name in $UxValueNames) {
        $value = Get-DwordValue -Path $UxPath -Name $name
        if ($value -ne 1) {
            $findings += ("{0}\{1} is {2}, expected 1" -f $UxPath, $name, $(if ($null -eq $value) { 'missing' } else { $value }))
        }
    }

    $blockingPolicy = Get-DwordValue -Path $PolicyPath -Name $BlockingPolicyName
    if ($blockingPolicy -eq 1) {
        $findings += ("{0}\{1} is 1, which turns off auto-restart notifications" -f $PolicyPath, $BlockingPolicyName)
    }

    if ($findings.Count -gt 0) {
        Write-Output "NON-COMPLIANT: Windows Update restart notifications are not fully enabled."
        $findings | ForEach-Object { Write-Output ("  - " + $_) }
        exit 1
    }

    Write-Output "COMPLIANT: Windows Update restart notifications are enabled."
    exit 0
}
catch {
    Write-Output ("Evaluation error: " + $_.Exception.Message)
    exit 1
}
