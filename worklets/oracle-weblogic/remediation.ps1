<#
=====================================================================
 WORKLET B - Remove Oracle WebLogic / Fusion Middleware  :: REMEDIATION
=====================================================================
 Fully uninstalls Oracle WebLogic / Fusion Middleware and purges the
 Log4j leftover. Steps:
   1. Stop + delete Oracle middleware Windows services (NodeManager,
      beasvc, etc.).
   2. Stop WebLogic-hosting java processes.
   3. Best-effort run the OUI deinstaller (deinstall.cmd) silently.
   4. Forcibly remove the Oracle home roots and any WebLogic domains.
   5. Remove the Oracle central inventory.
   6. Remove Oracle registry hives + any Oracle uninstall entries.
   7. Remove Oracle Start Menu shortcuts.
   8. Remove stray/recycled vulnerable log4j-core jars + empty Recycle Bin.
   9. Re-verify.

 *** DESTRUCTIVE: this DELETES C:\Oracle and all WebLogic domains/data
     under it. There is no in-place recovery. Confirm nothing on this
     host depends on WebLogic before broad rollout, and pilot on a
     single asset first. Adjust $OracleRoots if your home lives
     elsewhere or you must preserve specific domain data. ***
#>

$ErrorActionPreference = 'Continue'

# --- Tunables (keep in sync with the evaluation script) -------------
$OracleRoots       = @('C:\Oracle')
$InventoryPaths    = @('C:\Program Files\Oracle\Inventory', 'C:\Program Files (x86)\Oracle\Inventory')
$OracleRegKeys     = @('HKLM:\SOFTWARE\Oracle', 'HKLM:\SOFTWARE\WOW6432Node\Oracle')
$OracleSvcPatterns = @('Oracle WebLogic*', '*NodeManager*', 'Oracle*Service*', 'beasvc*')
$WlsProcesses      = @('beasvc', 'nodemanager')   # java/javaw handled by Worklet A
$VulnLog4jPattern  = 'log4j-core-2\.(?:[0-9]|1[0-6])\.'
# Primary Oracle home that holds the OUI deinstaller (best-effort silent uninstall).
$OracleHome        = 'C:\Oracle\Middleware\Oracle_Home'
$RunDeinstaller    = $true
# --------------------------------------------------------------------

Write-Output "=== Oracle WebLogic removal started: $(Get-Date -Format s) ==="

# 1) Stop + delete Oracle middleware services.
$svcs = Get-Service -ErrorAction SilentlyContinue | Where-Object {
    $s = $_
    ($OracleSvcPatterns | Where-Object { $s.Name -like $_ -or $s.DisplayName -like $_ }).Count -gt 0
}
foreach ($s in $svcs) {
    Write-Output "Stopping + deleting service: $($s.Name) ($($s.DisplayName))"
    Stop-Service -Name $s.Name -Force -ErrorAction SilentlyContinue
    & sc.exe delete "$($s.Name)" | Out-Null
}

# 2) Stop WebLogic-hosting processes.
foreach ($proc in $WlsProcesses) {
    Get-Process -Name $proc -ErrorAction SilentlyContinue | ForEach-Object {
        Write-Output "Stopping process: $($_.ProcessName) (PID $($_.Id))"
        Stop-Process -Id $_.Id -Force -ErrorAction SilentlyContinue
    }
}

# 3) Best-effort OUI silent deinstall (cleans the central inventory entry properly).
if ($RunDeinstaller) {
    $deinstall = Join-Path $OracleHome 'oui\bin\deinstall.cmd'
    if (Test-Path $deinstall) {
        Write-Output "Running OUI deinstaller (best-effort, silent): $deinstall"
        try {
            $log = Join-Path $env:TEMP 'oracle_deinstall.log'
            $p = Start-Process -FilePath $deinstall -ArgumentList @('-silent') `
                    -Wait -PassThru -WindowStyle Hidden `
                    -RedirectStandardOutput $log -RedirectStandardError "$log.err"
            Write-Output "  Deinstaller exit code: $($p.ExitCode). Log: $log"
        } catch {
            Write-Output "  Deinstaller failed (continuing with forced removal): $($_.Exception.Message)"
        }
    } else {
        Write-Output "OUI deinstaller not found at $deinstall; proceeding with forced removal."
    }
}

# 4) Forcibly remove Oracle home roots (and everything under them, incl. domains).
foreach ($root in $OracleRoots) {
    if (Test-Path $root) {
        Write-Output "Removing Oracle root: $root"
        Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction SilentlyContinue
        if (Test-Path $root) { Write-Output "  WARNING: $root still present (files may be locked)." }
    }
}

# 5) Remove central inventory.
foreach ($inv in $InventoryPaths) {
    if (Test-Path $inv) {
        Write-Output "Removing inventory: $inv"
        Remove-Item -LiteralPath $inv -Recurse -Force -ErrorAction SilentlyContinue
    }
}

# 6) Remove Oracle registry hives + Oracle uninstall entries.
foreach ($rk in $OracleRegKeys) {
    if (Test-Path $rk) {
        Write-Output "Removing registry key: $rk"
        Remove-Item -LiteralPath $rk -Recurse -Force -ErrorAction SilentlyContinue
    }
}
$uninstallRoots = @(
    'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall',
    'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall'
)
foreach ($ur in $uninstallRoots) {
    if (-not (Test-Path $ur)) { continue }
    Get-ChildItem $ur -ErrorAction SilentlyContinue | ForEach-Object {
        $p = $null
        try { $p = Get-ItemProperty $_.PSPath -ErrorAction Stop } catch { return }
        if ($p.DisplayName -and ($p.DisplayName -like '*WebLogic*' -or
                                 $p.DisplayName -like '*Fusion Middleware*' -or
                                 ($p.Publisher -like '*Oracle*' -and $p.DisplayName -notlike '*Java*'))) {
            Write-Output "Removing Oracle uninstall entry: $($p.DisplayName)"
            Remove-Item -LiteralPath $_.PSPath -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
}

# 7) Remove Oracle Start Menu shortcuts.
$startMenus = @(
    "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\Oracle*",
    "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\Oracle WebLogic*"
)
foreach ($sm in $startMenus) {
    Get-Item -Path $sm -ErrorAction SilentlyContinue | ForEach-Object {
        Write-Output "Removing Start Menu folder: $($_.FullName)"
        Remove-Item -LiteralPath $_.FullName -Recurse -Force -ErrorAction SilentlyContinue
    }
}

# 8) Remove stray vulnerable log4j-core jars, then empty the Recycle Bin.
$removed = 0
foreach ($drive in (Get-PSDrive -PSProvider FileSystem | Where-Object { $_.Used -ne $null })) {
    try {
        Get-ChildItem -Path "$($drive.Name):\" -Recurse -File -Force -Filter 'log4j-core-*.jar' -ErrorAction SilentlyContinue |
            Where-Object { $_.Name -match $VulnLog4jPattern } |
            ForEach-Object {
                try {
                    Remove-Item -LiteralPath $_.FullName -Force -ErrorAction Stop
                    Write-Output "Removed log4j jar: $($_.FullName)"
                    $removed++
                } catch { Write-Output "FAILED to remove: $($_.FullName) -> $($_.Exception.Message)" }
            }
    } catch { }
}
try {
    Clear-RecycleBin -Force -ErrorAction Stop
    Write-Output "Recycle Bin emptied."
} catch {
    Write-Output "Clear-RecycleBin skipped/failed: $($_.Exception.Message)"
}
Write-Output "log4j jars removed: $removed"

# 9) Re-verify.
$still = @()
foreach ($root in $OracleRoots)    { if (Test-Path $root) { $still += $root } }
foreach ($inv  in $InventoryPaths) { if (Test-Path $inv)  { $still += $inv } }
foreach ($rk   in $OracleRegKeys)  { if (Test-Path $rk)   { $still += $rk } }

if ($still.Count -gt 0) {
    Write-Output "WARNING: Oracle artifacts remain (likely locked files - a reboot may be required):"
    $still | ForEach-Object { Write-Output "  - $_" }
    Write-Output "=== Completed WITH WARNINGS: $(Get-Date -Format s) ==="
    exit 1
}

Write-Output "SUCCESS: Oracle WebLogic / Fusion Middleware removed."
Write-Output "=== Completed: $(Get-Date -Format s) ==="
exit 0
