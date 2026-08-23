<#
    Automox worklet REMEDIATION - Contoso WU Reboot Nag (user-session toast).
    Runs as SYSTEM in the Automox agent's 32-BIT PowerShell host.

    Installs the payload and registers "\Contoso\WU Reboot Nag", an HOURLY
    scheduled task that runs in the LOGGED-ON USER's session.

    Why a scheduled task instead of toasting from here: the Intune original ran
    with "Run using logged-on credentials = Yes", so its HKCU marker and its
    WinRT toast both landed in the user's session. An Automox worklet runs as
    SYSTEM in session 0, where HKCU: is the SYSTEM profile and a WinRT toast is
    never delivered to anyone. Intune also ran the pair HOURLY, whereas the
    Automox agent scans this group only every 240 minutes - which is also the
    nag interval, so a direct port would drift the nag to 4-8 hours. The task
    preserves both the session context and the cadence.

    This script does NOT reboot, does not touch any Windows Update policy
    surface, and does not notify the user. The payload it installs decides
    whether a toast is warranted.

    Idempotent: safe to re-run; -Force re-registers the task in place.
#>

$PayloadVersion = '2.1.0'

$InstallDir = Join-Path $env:ProgramData 'Contoso\WURebootNag'
$ScriptPath = Join-Path $InstallDir 'Show-WURebootNag.ps1'
$StampPath  = Join-Path $InstallDir 'payload.version'
$TaskPath   = '\Contoso\'
$TaskName   = 'WU Reboot Nag'

# Base64 of payload\Show-WURebootNag.ps1 - regenerate with build-remediation.ps1
$PayloadB64 = '@@PAYLOAD_B64@@'

try {
    if (-not (Test-Path -Path $InstallDir)) {
        New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
    }

    $bytes = [Convert]::FromBase64String($PayloadB64)
    [System.IO.File]::WriteAllBytes($ScriptPath, $bytes)
    Set-Content -Path $StampPath -Value $PayloadVersion -Encoding ASCII -Force

    # Build the action as a LITERAL string. This host is 32-bit, so touching
    # System32 through the filesystem would be redirected to SysWOW64 - but a
    # string is not redirected, and the 64-bit Task Scheduler service resolves
    # it to real System32 (64-bit PowerShell) at run time, matching the Intune
    # original's "Run script in 64-bit PowerShell = Yes".
    $psExe  = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $psArgs = ('-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File "{0}"' -f $ScriptPath)
    $action = New-ScheduledTaskAction -Execute $psExe -Argument $psArgs

    # Hourly forever: daily re-arm, repeating every hour for the rest of the day.
    $trigger = New-ScheduledTaskTrigger -Daily -At '00:07'
    $trigger.Repetition = (New-ScheduledTaskTrigger -Once -At '00:07' `
        -RepetitionInterval (New-TimeSpan -Hours 1) `
        -RepetitionDuration (New-TimeSpan -Hours 23 -Minutes 55)).Repetition

    # BUILTIN\Users by SID (locale independent). A group principal makes the
    # task run interactively for whichever member is logged on - the closest
    # equivalent to Intune's "run as the logged-on user".
    $principal = New-ScheduledTaskPrincipal -GroupId 'S-1-5-32-545' -RunLevel Limited

    $settings = New-ScheduledTaskSettingsSet `
        -AllowStartIfOnBatteries `
        -DontStopIfGoingOnBatteries `
        -StartWhenAvailable `
        -MultipleInstances IgnoreNew `
        -ExecutionTimeLimit (New-TimeSpan -Minutes 10)

    $desc = 'Contoso EUC - reminds the logged-on user when Windows Update has a pending restart. Installed and maintained by Automox. Shows a toast at most once every 4 hours and stands down once Windows own final warning takes over.'

    Register-ScheduledTask -TaskPath $TaskPath -TaskName $TaskName `
        -Action $action -Trigger $trigger -Principal $principal `
        -Settings $settings -Description $desc -Force | Out-Null

    $check = Get-ScheduledTask -TaskPath $TaskPath -TaskName $TaskName -ErrorAction Stop
    Write-Output ("Installed payload {0} to {1}; task '{2}{3}' registered, state {4}, hourly in user session." -f `
        $PayloadVersion, $ScriptPath, $TaskPath, $TaskName, $check.State)
    exit 0
}
catch {
    Write-Output ("Remediation error: " + $_.Exception.Message)
    exit 1
}
