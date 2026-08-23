<#
    Automox worklet EVALUATION - Contoso WU Reboot Nag (user-session toast).
    Runs as SYSTEM in the Automox agent's 32-BIT PowerShell host.

    Contract: exit 0 = compliant (no action), exit 1 = run remediation.

    This worklet does NOT show the toast itself - it installs and maintains the
    user-context scheduled task "\Contoso\WU Reboot Nag" that does. So evaluation
    only asks: is the payload present, current, and is the task registered and
    enabled? All user-facing gating (pending reboot, deadline, 4-hour nag
    interval) lives in the payload and runs in the user's session.

    Side-effect free: reads only. Every branch exits explicitly.
#>

$PayloadVersion = '2.1.0'

$InstallDir = Join-Path $env:ProgramData 'Contoso\WURebootNag'
$ScriptPath = Join-Path $InstallDir 'Show-WURebootNag.ps1'
$StampPath  = Join-Path $InstallDir 'payload.version'
$TaskPath   = '\Contoso\'
$TaskName   = 'WU Reboot Nag'

try {
    if (-not (Test-Path -Path $ScriptPath)) {
        Write-Output "Payload script not installed - remediate."
        exit 1
    }

    $stamp = ''
    if (Test-Path -Path $StampPath) {
        $stamp = (Get-Content -Path $StampPath -Raw -ErrorAction SilentlyContinue)
        if ($null -ne $stamp) { $stamp = $stamp.Trim() }
    }
    if ($stamp -ne $PayloadVersion) {
        Write-Output ("Payload version '{0}' does not match expected '{1}' - remediate." -f $stamp, $PayloadVersion)
        exit 1
    }

    $task = Get-ScheduledTask -TaskPath $TaskPath -TaskName $TaskName -ErrorAction SilentlyContinue
    if ($null -eq $task) {
        Write-Output "Scheduled task '$TaskPath$TaskName' not registered - remediate."
        exit 1
    }
    if ($task.State -eq 'Disabled') {
        Write-Output "Scheduled task '$TaskPath$TaskName' is disabled - remediate."
        exit 1
    }

    # Confirm the task still points at the installed payload (catches a stale
    # action left behind by an older payload path).
    $execArgs = ($task.Actions | ForEach-Object { "$($_.Execute) $($_.Arguments)" }) -join ' '
    if ($execArgs -notlike "*$ScriptPath*") {
        Write-Output "Scheduled task action does not reference the installed payload - remediate."
        exit 1
    }

    Write-Output ("Compliant: payload {0} installed, task '{1}{2}' present and {3}." -f $PayloadVersion, $TaskPath, $TaskName, $task.State)
    exit 0
}
catch {
    # Fail closed: an evaluation error must never trigger a redeploy loop.
    Write-Output ("Evaluation error, exiting compliant: " + $_.Exception.Message)
    exit 0
}
