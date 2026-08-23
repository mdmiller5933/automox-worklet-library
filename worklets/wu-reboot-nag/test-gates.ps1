<#
    Truth table for the nag gates. Dot-sources the REAL payload (via the
    CONTOSO_NAG_DOTSOURCE hook) so this tests the shipped Get-NagDecision rather
    than a copy that could drift from it.

    The whole point: prove the toast fires ONLY when a restart is genuinely
    outstanding, and stays silent in every other state.
#>
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $MyInvocation.MyCommand.Path

$env:CONTOSO_NAG_DOTSOURCE = '1'
try { . (Join-Path $root 'payload\Show-WURebootNag.ps1') }
finally { Remove-Item Env:\CONTOSO_NAG_DOTSOURCE -ErrorAction SilentlyContinue }

$now  = [datetime]::SpecifyKind([datetime]'2026-08-16T18:00:00', 'Utc')
$soon = $now.AddHours(6)      # deadline still ahead
$past = $now.AddHours(-2)     # deadline already gone

$cases = @(
    @{ n='no WU pending';                     wu=$false; os=$true;  dl=$soon; last=$null;              expect=$false }
    @{ n='no WU pending, OS pending (app)';   wu=$false; os=$true;  dl=$soon; last=$null;              expect=$false }
    @{ n='WU key STALE (no OS corroboration)';wu=$true;  os=$false; dl=$soon; last=$null;              expect=$false }
    @{ n='WU+OS but NO anchor';               wu=$true;  os=$true;  dl=$null; last=$null;              expect=$false }
    @{ n='deadline already passed';           wu=$true;  os=$true;  dl=$past; last=$null;              expect=$false }
    @{ n='throttled (toast 1h ago)';          wu=$true;  os=$true;  dl=$soon; last=$now.AddHours(-1);  expect=$false }
    @{ n='throttled (toast 3.9h ago)';        wu=$true;  os=$true;  dl=$soon; last=$now.AddHours(-3.9);expect=$false }
    @{ n='GENUINE - first toast';             wu=$true;  os=$true;  dl=$soon; last=$null;              expect=$true  }
    @{ n='GENUINE - 4h elapsed';              wu=$true;  os=$true;  dl=$soon; last=$now.AddHours(-4.1);expect=$true  }
    @{ n='GENUINE - deadline 30 min out';     wu=$true;  os=$true;  dl=$now.AddMinutes(30); last=$null;expect=$true  }
)

$fail = 0
foreach ($c in $cases) {
    $d = Get-NagDecision -WuPending $c.wu -OsCorroborated $c.os -DeadlineUtc $c.dl `
         -NowUtc $now -LastToastUtc $c.last -NagIntervalHours 4
    $ok = ($d.Act -eq $c.expect)
    if (-not $ok) { $fail++ }
    Write-Output ("  [{0}] {1,-34} Act={2,-5} expect={3,-5} :: {4}" -f `
        $(if($ok){'PASS'}else{'FAIL'}), $c.n, $d.Act, $c.expect, $d.Reason)
}

Write-Output ""
if ($fail) { Write-Output ("TRUTH TABLE: {0} FAILURE(S)" -f $fail); exit 1 }
Write-Output ("TRUTH TABLE: all {0} cases pass - toast fires in {1} genuine states only." -f `
    $cases.Count, @($cases | Where-Object { $_.expect }).Count)

Write-Output ""
Write-Output "=== LIVE STATE ON THIS MACHINE ==="
Write-Output ("  Test-WUPendingReboot              : {0}" -f (Test-WUPendingReboot))
Write-Output ("  Test-OsRebootPendingCorroboration : {0}" -f (Test-OsRebootPendingCorroboration))
$live = Get-EstimatedForcedRestartUtc -GranthamHoursDefault 24
Write-Output ("  Get-EstimatedForcedRestartUtc     : {0}" -f $(if($live){$live.ToLocalTime()}else{'$null (unsubstantiated)'}))
exit 0
